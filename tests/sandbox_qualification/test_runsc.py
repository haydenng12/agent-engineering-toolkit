"""Explicit qualification, not part of ordinary runc CI."""
import dataclasses
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"sandbox_real"))
from test_docker import DockerTests as Fixture
from aet import sandbox as sb
from aet.harness import Role

class RunscQualification(Fixture):
    def setUp(self):
        super().setUp()
        self.grant=dataclasses.replace(self.grant,runtime="runsc",memory_mib=512,pids=128)
        self.data.update(memory_mib=512,pids=128)
        self.data["runtime"]="runsc"

    def test_runtime_identity_and_isolation(self):
        code="""import os,socket
from pathlib import Path
assert os.getuid()==65532
assert set(n for _,n in socket.if_nameindex())=={"lo"}
assert not Path("/var/run/docker.sock").exists()
assert not Path("/workspace/.env").exists()
assert Path("/workspace/app/src/main.py").read_text()=="VALUE=42\\n"
try: Path("/workspace/app/src/main.py").write_text("bad")
except OSError: pass
else: raise AssertionError("readonly denied")
"""
        result=self.run_code(code,role=Role.REVIEWER)
        self.assertEqual(result["outcome"],"completed")
        self.assertEqual(result["backend"]["runtime"],"runsc")

    def test_host_cgroup_and_scratch(self):
        # gVisor enforces aggregate host cgroups, not guest task counts.
        import concurrent.futures,threading,time,json
        channel=sb.Duplex();cancel=threading.Event()
        code="""import os,errno,time
from pathlib import Path
try:
    with Path('/tmp/fill').open('wb') as f:
        for _ in range(32): f.write(b'x'*1048576)
except OSError as e:
    assert e.errno==errno.ENOSPC
else: raise AssertionError('scratch not bounded')
print('ready',flush=True)
time.sleep(90)
"""
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(self.run_code,code,channel=channel,cancelled=cancel.is_set)
            try:
                end=time.monotonic()+20;data=b""
                while b"ready\n" not in data and time.monotonic()<end and not future.done():
                    data+=channel.receive(0.1) or b""
                self.assertIn(b"ready\n",data)
                record=next(json.loads(p.read_bytes()) for p in self.state.glob("aet-*/run.json"))
                info=sb.Docker(self.state).inspect(record["name"])
                pid=info["State"]["Pid"]
                line=next(x for x in Path(f"/proc/{pid}/cgroup").read_text().splitlines() if x.startswith("0::"))
                cg=Path("/sys/fs/cgroup")/line[3:].lstrip("/")
                # Effective limits may be on an ancestor cgroup.
                ancestry=[cg,*cg.parents]
                ancestry=[p for p in ancestry if p.is_relative_to("/sys/fs/cgroup")]
                def numeric(name):
                    return [int(v) for p in ancestry if (p/name).is_file()
                            for v in [(p/name).read_text().strip()] if v.isdigit()]
                self.assertIn(512*1024*1024,numeric("memory.max"))
                self.assertIn(0,numeric("memory.swap.max"))
                self.assertIn(128,numeric("pids.max"))
                ratios=[]
                for p in ancestry:
                    if (p/"cpu.max").is_file():
                        q,period=(p/"cpu.max").read_text().split()
                        if q.isdigit():ratios.append(int(q)/int(period))
                self.assertIn(0.5,ratios)
            finally:cancel.set()
            self.assertEqual(future.result(timeout=20)["outcome"],"cancelled")

# Host cgroup limits are not equivalent to guest process limits.

def load_tests(loader,tests,pattern):
    return unittest.TestSuite(RunscQualification(n) for n in (
        "test_runtime_identity_and_isolation","test_writable_overlay_is_ephemeral",
        "test_cancellation_and_duplex","test_exit_timeout_and_log_cap",
        "test_host_cgroup_and_scratch","test_controller_crash_and_restart_cleanup",
        "test_independent_deadline_on_stalled_controller","test_concurrent_workspaces",
        "test_aggregate_admission","test_export_changes_without_host_mutation","test_missing_image_denied"))
