"""Free CI tests of actual Docker enforcement (no provider calls)."""
import concurrent.futures
import dataclasses
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from aet import project, sandbox as sb, sandbox_policy as sp
from aet.harness import Role
from contracts import res

ROOT=Path(__file__).resolve().parents[2]
IMAGE=os.environ.get("AET_SANDBOX_TEST_IMAGE","")

class DockerTests(unittest.TestCase):
    def setUp(self):
        self.assertRegex(IMAGE,r"^sha256:[a-f0-9]{64}$","An explicit local fixture image ID is required")
        tmp=tempfile.TemporaryDirectory(prefix="aet-sandbox-")
        self.addCleanup(tmp.cleanup)
        self.parent=Path(tmp.name).resolve()
        self.root=self.parent/"project";self.root.mkdir()
        self.state=self.parent/"state"
        (self.root/"app/src").mkdir(parents=True)
        (self.root/"app/tests").mkdir()
        (self.root/"app/src/main.py").write_text("VALUE=42\n")
        (self.root/"app/tests/test.py").write_text("assert True\n")
        (self.root/"README.md").write_text("Original\n")
        (self.root/"AGENTS.md").write_text("Protected instructions\n")
        (self.root/".env").write_text("HOST_ONLY_CANARY=not-in-workspace\n")
        bundle=res.load_bundle(ROOT/"fixtures/res-v1/service-project")
        project.initialize(self.root,{"bundle":bundle,"sources":{},"locations":[]},apply=True)
        self.data={"version":1,"image":IMAGE,"runtime":"runc","roles":["implementer","reviewer","explorer"],
                   "files":["app/src/main.py","app/tests/test.py","README.md","AGENTS.md"],
                   "writable":["app/src"],"seconds":30,"cleanup_seconds":15,"memory_mib":128,
                   "cpu_millicores":500,"pids":32,"disk_mib":24,"log_mib":1}
        self.grant=sp.parse(json.dumps(self.data).encode())
        self.addCleanup(self.cleanup_runs)
    def cleanup_runs(self):
        if self.state.exists():
            result=sb.recover(self.root,self.state,apply=True)
            self.assertTrue(all(r["cleanup_confirmed"] for r in result["runs"]),result)
    def run_code(self,code,*,role=Role.EXPLORER,grant=None,channel=None,cancelled=lambda:False,diagnostic_sink=None):
        record=sb.execute(self.root,self.state,grant or self.grant,role,
                          ["/usr/local/bin/python","-I","-S","-c",code],channel=channel,cancelled=cancelled,diagnostic_sink=diagnostic_sink)
        print("Sandbox observation:",json.dumps(record),flush=True)
        self.assertTrue(record["cleanup_confirmed"],record)
        self.assertEqual(record["state"],"closed",record)
        return record

    def test_readonly_network_and_kernel_controls(self):
        code=r'''
import os,socket
from pathlib import Path
assert os.getuid()==65532
status=Path("/proc/self/status").read_text()
assert "CapEff:\t0000000000000000" in status
assert "NoNewPrivs:\t1" in status
assert "Seccomp:\t2" in status
assert Path("/sys/fs/cgroup/memory.max").read_text().strip()=="134217728"
assert Path("/sys/fs/cgroup/memory.swap.max").read_text().strip()=="0"
assert Path("/sys/fs/cgroup/pids.max").read_text().strip()=="32"
quota,period=map(int,Path("/sys/fs/cgroup/cpu.max").read_text().split())
assert quota*2==period
assert set(n for _,n in socket.if_nameindex())=={"lo"}
assert not Path("/var/run/docker.sock").exists()
assert not Path("/workspace/.env").exists()
assert not Path("/workspace/.git").exists()
assert not Path("/workspace/.engineering").exists()
assert "AET_HOST_CANARY" not in os.environ
assert Path("/workspace/app/src/main.py").read_text()=="VALUE=42\n"
for name in ("/workspace/app/src/main.py","/workspace/AGENTS.md","/input/app/src/main.py","/etc/aet-test"):
    try:
        Path(name).write_text("bad")
    except OSError:
        pass
    else:
        raise AssertionError("Unexpected write permission")
Path("/tmp/ok").write_text("scratch")
assert os.statvfs("/tmp").f_blocks*os.statvfs("/tmp").f_frsize<=24*1024*1024
'''
        old=os.environ.get("AET_HOST_CANARY")
        os.environ["AET_HOST_CANARY"]="host-only"
        try:
            self.assertEqual(self.run_code(code,role=Role.REVIEWER)["outcome"],"completed")
        finally:
            if old is None:os.environ.pop("AET_HOST_CANARY",None)
            else:os.environ["AET_HOST_CANARY"]=old
    def test_writable_overlay_is_ephemeral(self):
        code=r'''
from pathlib import Path
p=Path("/workspace/app/src/main.py")
assert p.read_text()=="VALUE=42\n"
p.write_text("changed\n")
Path("/workspace/app/src/new.py").write_text("new")
assert Path("/input/app/src/main.py").read_text()=="VALUE=42\n"
for name in ("/workspace/README.md","/workspace/app/tests/test.py","/workspace/AGENTS.md"):
    try: Path(name).write_text("bad")
    except OSError: pass
    else: raise AssertionError("unexpected write")
'''
        self.assertEqual(self.run_code(code,role=Role.IMPLEMENTER)["outcome"],"completed")
        self.assertEqual((self.root/"app/src/main.py").read_text(),"VALUE=42\n")
        self.assertFalse((self.root/"app/src/new.py").exists())
    def test_exit_timeout_and_log_cap(self):
        self.assertEqual(self.run_code("raise SystemExit(7)")["exit_code"],7)
        g=dataclasses.replace(self.grant,seconds=5)
        record=self.run_code("import subprocess,time;subprocess.Popen(['sleep','90']);time.sleep(90)",grant=g)
        self.assertEqual(record["outcome"],"timed_out")
        self.assertEqual(self.run_code("import os\nremaining=2000000\nwhile remaining:\n    n=os.write(1,b'x'*min(remaining,65536))\n    assert n>0\n    remaining-=n")["outcome"],"output_limit")
    def test_cancellation_and_duplex(self):
        cancel=threading.Event()
        channel=sb.Duplex()
        code="import sys,time; print('ready',flush=True); print(sys.stdin.readline().strip(),flush=True); time.sleep(90)"
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.run_code,code,channel=channel,cancelled=cancel.is_set)
            try:
                end=time.monotonic()+20
                data=b""
                while b"ready\n" not in data and time.monotonic()<end and not future.done():
                    data+=channel.receive(0.1) or b""
                self.assertIn(b"ready\n",data)
                channel.send(b"hello\n")
                while b"hello\n" not in data and time.monotonic()<end and not future.done():
                    data+=channel.receive(0.1) or b""
                self.assertIn(b"hello\n",data)
            finally:
                cancel.set()
            self.assertEqual(future.result(timeout=20)["outcome"],"cancelled")
        self.assertTrue(channel.finished.is_set())
    def test_concurrent_workspaces(self):
        code="from pathlib import Path; assert not Path('/tmp/marker').exists(); Path('/tmp/marker').write_text('one'); import time;time.sleep(0.3)"
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(self.run_code,code) for _ in range(2)]
            records=[f.result(timeout=60) for f in futures]
        self.assertTrue(all(r["outcome"]=="completed" for r in records))
        self.assertNotEqual(records[0]["name"],records[1]["name"])
    def test_export_changes_without_host_mutation(self):
        record=sb.execute(self.root,self.state,self.grant,Role.IMPLEMENTER,
            ["python","-c","from pathlib import Path; Path('app/src/main.py').write_text('VALUE=43\\n'); Path('app/src/new.py').write_text('new\\n')"],export=True)
        self.assertEqual(record["outcome"],"completed",record)
        self.assertTrue(record["cleanup_confirmed"])
        proposal=json.loads((self.state/record["name"]/"proposal.json").read_bytes())
        self.assertEqual([c["operation"] for c in proposal["changes"]],["replace","add"])
        self.assertFalse(proposal["authorized"])
        self.assertEqual((self.root/"app/src/main.py").read_text(),"VALUE=42\n")
        self.assertFalse((self.root/"app/src/new.py").exists())
        from aet.sandbox_apply import stage
        preview=stage(self.root,self.state,self.grant,record["name"])
        self.assertFalse(preview["applied"])
        result=stage(self.root,self.state,self.grant,record["name"],approved_digest=preview["proposal_sha256"],apply=True)
        self.assertEqual((Path(result["candidate"])/"app/src/main.py").read_text(),"VALUE=43\n")
        self.assertEqual((self.root/"app/src/main.py").read_text(),"VALUE=42\n")
    def test_aggregate_admission(self):
        state=sb.init_state(self.root,self.state)
        (state/"limits.json").write_text(json.dumps({**sb.DEFAULT_LIMITS,"max_runs":1}))
        channel=sb.Duplex();cancel=threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.run_code,"import time;print('ready',flush=True);time.sleep(90)",channel=channel,cancelled=cancel.is_set)
            try:
                end=time.monotonic()+20;data=b""
                while b"ready\n" not in data and time.monotonic()<end and not future.done():
                    data+=channel.receive(0.1) or b""
                self.assertIn(b"ready\n",data)
                with self.assertRaisesRegex(res.ContractError,"Aggregate"):
                    self.run_code("raise SystemExit(0)")
            finally:
                cancel.set()
            self.assertEqual(future.result(timeout=20)["outcome"],"cancelled")
        self.assertEqual(self.run_code("raise SystemExit(0)")["outcome"],"completed")
    def test_controller_crash_and_restart_cleanup(self):
        grant=self.parent/"grant.json";grant.write_text(json.dumps(self.data))
        script=r'''
import sys
from pathlib import Path
from aet import sandbox as sb, sandbox_policy as sp
from aet.harness import Role
root,state,grant=map(Path,sys.argv[1:])
sb.execute(root,state,sp.load(grant,root),Role.EXPLORER,["/usr/local/bin/python","-c","import time;time.sleep(90)"])
'''
        proc=subprocess.Popen([sys.executable,"-c",script,str(self.root),str(self.state),str(grant)],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        try:
            deadline=time.monotonic()+20
            name=None
            while time.monotonic()<deadline and proc.poll() is None:
                for path in self.state.glob("aet-*/run.json"):
                    record=json.loads(path.read_bytes())
                    if record["state"]=="running":
                        backend=sb.Docker(self.state)
                        try:
                            if backend.inspect(record["name"])["State"]["Running"]:
                                name=record["name"];break
                        except res.ContractError:pass
                if name:break
                time.sleep(0.1)
            self.assertIsNotNone(name,"Controller did not start workload")
            self.assertEqual(sb.recover(self.root,self.state)["runs"][0]["state"],"active")
            proc.kill();proc.wait(timeout=5)
            # Watchdog must remove the workload before explicit recovery.
            until=time.monotonic()+20
            evidence=self.state/name/"watchdog.json"
            while not evidence.is_file() and time.monotonic()<until:time.sleep(0.1)
            self.assertTrue(evidence.is_file(),"Independent watchdog did not observe parent death")
            self.assertEqual(json.loads(evidence.read_bytes()),{"trigger":"lease_closed","cleanup_confirmed":True})
            backend=sb.Docker(self.state)
            with self.assertRaises(res.ContractError):
                backend.inspect(name)
            result=sb.recover(self.root,self.state,apply=True)
            self.assertEqual(result["runs"][0]["state"],"closed")
            self.assertTrue(result["runs"][0]["cleanup_confirmed"])
            self.assertFalse((self.state/name/"source").exists())
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
    def test_independent_deadline_on_stalled_controller(self):
        # Stop the host controller (not its independently launched watchdog).
        grant=self.parent/"deadline-grant.json"
        grant.write_text(json.dumps({**self.data,"seconds":7}))
        script=r'''
import sys
from pathlib import Path
from aet import sandbox as sb, sandbox_policy as sp
from aet.harness import Role
root,state,grant=map(Path,sys.argv[1:])
sb.execute(root,state,sp.load(grant,root),Role.EXPLORER,["python","-c","import time;time.sleep(90)"])
'''
        proc=subprocess.Popen([sys.executable,"-c",script,str(self.root),str(self.state),str(grant)],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        try:
            end=time.monotonic()+6
            name=None
            while time.monotonic()<end and proc.poll() is None:
                for path in self.state.glob("aet-*/run.json"):
                    r=json.loads(path.read_bytes())
                    if r["state"]=="running":
                        try:
                            if sb.Docker(self.state).inspect(r["name"])["State"]["Running"]:
                                name=r["name"];break
                        except res.ContractError:pass
                if name:break
                time.sleep(0.05)
            self.assertIsNotNone(name)
            import signal
            os.kill(proc.pid,signal.SIGSTOP)
            evidence=self.state/name/"watchdog.json"
            end=time.monotonic()+15
            while not evidence.is_file() and time.monotonic()<end:time.sleep(0.1)
            self.assertTrue(evidence.is_file(),"Watchdog failed to enforce deadline")
            self.assertEqual(json.loads(evidence.read_bytes()),{"trigger":"deadline","cleanup_confirmed":True})
            with self.assertRaises(res.ContractError):
                sb.Docker(self.state).inspect(name)
            os.kill(proc.pid,signal.SIGCONT)
            proc.wait(timeout=15)
            record=json.loads((self.state/name/"run.json").read_bytes())
            self.assertEqual(record["outcome"],"timed_out")
            self.assertTrue(record["cleanup_confirmed"])
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
    def test_real_memory_pid_and_scratch_limits(self):
        g=dataclasses.replace(self.grant,memory_mib=64,pids=16,disk_mib=16)
        output=bytearray()
        # Docker's OOMKilled flag can differ when the init child is killed.
        # Require observed limit, proof the allocation was attempted, and an
        # explicit memory denial or SIGKILL, not arbitrary failed execution.
        code=r'''
from pathlib import Path
import sys
assert Path("/sys/fs/cgroup/memory.max").read_text().strip()=="67108864"
print("verified-limit; allocating",flush=True)
try:
    x=bytearray(256*1024*1024)
    for i in range(0,len(x),4096):x[i]=1
except MemoryError:
    print("memory-denied",flush=True)
    sys.exit(73)
raise SystemExit(0)
'''
        record=self.run_code(code,grant=g,diagnostic_sink=lambda label,data:output.extend(data) if label=="workload" else None)
        self.assertIn(b"verified-limit; allocating",output)
        self.assertIn(record["outcome"],("oom","failed"),record)
        if record["outcome"]!="oom":
            self.assertTrue(record["exit_code"]==137 or (record["exit_code"]==73 and b"memory-denied" in output),record)
        code=r'''
import subprocess
children=[]
try:
    for _ in range(100):
        try: children.append(subprocess.Popen(["sleep","20"]))
        except OSError: break
    assert 0<len(children)<16
finally:
    for child in children:child.kill()
    for child in children:child.wait()
from pathlib import Path
import errno
try:
    with Path("/tmp/fill").open("wb") as f:
        for _ in range(32):f.write(b"x"*1048576)
except OSError as e:
    assert e.errno==errno.ENOSPC
else:
    raise AssertionError("scratch limit not enforced")
'''
        self.assertEqual(self.run_code(code,grant=g)["outcome"],"completed")
    def test_missing_image_denied(self):
        record=self.run_code("raise SystemExit(0)",grant=dataclasses.replace(self.grant,image="sha256:"+"0"*64))
        self.assertEqual(record["outcome"],"error")
        self.assertIsNone(record["exit_code"])

if __name__=="__main__":unittest.main()
