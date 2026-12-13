"""Deterministic supervisor and policy tests; real daemon tests live separately."""
import copy
import dataclasses
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from aet import sandbox as sb, sandbox_policy as sp, project
from aet.harness import Role
from contracts import res

def grant_dict():
    return {"version":1,"image":"sha256:"+"a"*64,"runtime":"runc",
            "roles":["implementer","reviewer","explorer"],"files":["src/main.py","README.md"],
            "writable":["src"],"seconds":30,"cleanup_seconds":10,"memory_mib":128,
            "cpu_millicores":500,"pids":32,"disk_mib":32,"log_mib":1}

def parse(data=None):
    return sp.parse(json.dumps(data if data is not None else grant_dict()).encode())

def inspect_fixture(grant,snapshot,interactive=False):
    n=(grant.disk_mib*sp.MIB-4*sp.MIB)//(len(grant.writable)+1)
    opts=f"rw,nosuid,nodev,size={n},uid=65532,gid=65532,mode=0700"
    return {"Image":grant.image,"Config":{"User":"65532:65532","Entrypoint":[sb.ENTRY],"WorkingDir":"/workspace","OpenStdin":interactive},
            "HostConfig":{"Privileged":False,"ReadonlyRootfs":True,"NetworkMode":"none","PidMode":"","IpcMode":"private",
            "CgroupnsMode":"private","UTSMode":"","Runtime":grant.runtime,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],
            "Memory":grant.memory_mib*sp.MIB,"MemorySwap":grant.memory_mib*sp.MIB,"NanoCpus":grant.cpu_millicores*1000000,
            "PidsLimit":grant.pids,"ShmSize":4*sp.MIB,"LogConfig":{"Type":"none"},"RestartPolicy":{"Name":"no"},
            "Init":True,"Tmpfs":{path:opts for path in ["/tmp",*("/workspace/"+w for w in grant.writable)]}},
            "Mounts":[{"Type":"bind","Destination":dest,"RW":False,"Source":str(snapshot),"Propagation":"rprivate"}
                      for dest in ("/input","/workspace")],"State":{"Status":"exited","Error":"","Running":False,"ExitCode":0,"OOMKilled":False}}

class ProjectFixture:
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.parent=Path(t.name).resolve()
        self.root=self.parent/"project";self.root.mkdir()
        (self.root/"src").mkdir()
        (self.root/"src/main.py").write_bytes(b"print(1)\n")
        (self.root/"README.md").write_bytes(b"Human\n")
        project.initialize(self.root,project.discover(self.root),apply=True)
        self.bundle=project.load(self.root)

    def private_test_state(self):
        """Controller simulations can use private fixture state without a Linux daemon."""
        if sys.platform == "linux":
            return
        def fixture_state(root, path):
            state = sp.external_path(path, root)
            state.mkdir(mode=0o700, exist_ok=True)
            return state
        stub = patch.object(sb, "init_state", side_effect=fixture_state)
        stub.start()
        self.addCleanup(stub.stop)

class PolicyTests(ProjectFixture,unittest.TestCase):
    def test_grant_rejects_invalid_values(self):
        for k,v in (("version",True),("image","python:latest"),("runtime","host"),("roles",[]),
                    ("roles",["explorer","explorer"]),("roles",["admin"]),("files",[]),
                    ("files",["src/main.py","SRC/MAIN.PY"]),("files",["src","src/main.py"]),
                    ("files",[".env"]),("files",["../outside"]),("files",[".git/config"]),
                    ("files",["key.pem"]),("files",["src/a,b"]),("writable",[".github"]),
                    ("writable",["src","src/sub"]),("writable",["missing"]),("seconds",0),
                    ("cleanup_seconds",True),("memory_mib",32),("cpu_millicores",0),
                    ("pids",1),("disk_mib",256),("log_mib",0),("extra",True)):
            d=grant_dict();d[k]=v
            with self.subTest(k=k,v=v),self.assertRaises(res.ContractError):
                parse(d)
        with self.assertRaises(res.ContractError):
            sp.parse(b"[]")
    def test_external_grant_and_paths(self):
        path=self.parent/"grant.json";path.write_text(json.dumps(grant_dict()))
        self.assertEqual(sp.load(path,self.root),parse())
        self.assertEqual(sp.validate_grant(parse()),parse())
        with self.assertRaises(res.ContractError):
            sp.validate_grant(None)
        with self.assertRaises(res.ContractError):
            sp.validate_grant(dataclasses.replace(parse(),image="latest"))
        with self.assertRaises(res.ContractError):
            sp.external_path(self.root/"grant.json",self.root)
        with self.assertRaises(res.ContractError):
            sp.external_path(self.parent,self.root)
    def test_effective_read_only_and_deny(self):
        g=parse()
        e=sp.effective(g,self.bundle,Role.EXPLORER)
        self.assertEqual(e.writable,())
        for role in (Role.IMPLEMENTER,Role.REVIEWER):
            with self.assertRaises(res.ContractError):
                sp.effective(g,self.bundle,role)
        with self.assertRaises(res.ContractError):
            sp.effective(g,self.bundle,"explorer")
        b=copy.deepcopy(self.bundle)
        b["policy"]["sandbox"].update(status="confirmed",value="vm")
        with self.assertRaises(res.ContractError):
            sp.effective(g,b,Role.EXPLORER)
        b["policy"]["sandbox"]["value"]="hardened-container"
        b["policy"]["network"].update(status="confirmed",value={"mode":"deny-by-default","allowed_hosts":["example.com"]})
        with self.assertRaises(res.ContractError):
            sp.effective(g,b,Role.EXPLORER)
    def test_confirmed_policy_intersection(self):
        fixture=Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project"
        b=res.load_bundle(fixture)
        g=dataclasses.replace(parse(),writable=("app/src",),files=("app/src/a.py",))
        e=sp.effective(g,b,Role.IMPLEMENTER)
        self.assertEqual(e.writable,("app/src",))
        self.assertEqual(sp.effective(g,b,Role.REVIEWER).writable,())
        with self.assertRaises(res.ContractError):
            sp.effective(parse(),b,Role.IMPLEMENTER)
        b["policy"]["budgets"]["value"]["command_seconds"]=10
        self.assertEqual(sp.effective(g,b,Role.IMPLEMENTER).seconds,10)
        b["policy"]["budgets"]["value"]["memory_mib"]=32
        with self.assertRaises(res.ContractError):
            sp.effective(g,b,Role.IMPLEMENTER)
    def test_snapshot_copies_only_approved(self):
        (self.root/".env").write_text("secret")
        (self.root/"src/other.py").write_text("not included")
        g=parse()
        dest=self.parent/"snapshot"
        result=sp.snapshot(self.root,g,dest)
        self.assertEqual({f["path"] for f in result["files"]},set(g.files))
        self.assertFalse((dest/".env").exists())
        self.assertFalse((dest/"src/other.py").exists())
        self.assertEqual((dest/"src/main.py").read_bytes(),b"print(1)\n")
        sb.remove_snapshot(dest)
        with patch.object(sp,"MAX_SOURCE",1),self.assertRaises(res.ContractError):
            sp.snapshot(self.root,g,dest)
        sb.remove_snapshot(dest)
    def test_args_and_effective_inspection(self):
        g=parse();dest=self.parent/"snapshot"
        args=sb.create_args("aet-fixture",g,dest,["python","-c","print(1)"],True)
        for flag in ("--network=none","--pull=never","--read-only","--cap-drop=ALL","--interactive","--log-driver=none"):
            self.assertIn(flag,args)
        self.assertNotIn("--privileged",args)
        self.assertEqual(args[-3:],["python","-c","print(1)"])
        sb.assert_config(inspect_fixture(g,dest,True),g,dest,True)
        for key,value in (("Privileged",True),("NetworkMode","host"),("Memory",0),("CapAdd",["SYS_ADMIN"]),
                          ("ReadonlyRootfs",False),("Devices",[{}]),("Tmpfs",{})):
            d=inspect_fixture(g,dest);d["HostConfig"][key]=value
            with self.assertRaises(res.ContractError):
                sb.assert_config(d,g,dest)
        d=inspect_fixture(g,dest);d["Mounts"][0]["RW"]=True
        with self.assertRaises(res.ContractError):
            sb.assert_config(d,g,dest)
        d=inspect_fixture(g,dest);d["HostConfig"]["Tmpfs"]["/tmp"]="rw,size=1"
        with self.assertRaises(res.ContractError):
            sb.assert_config(d,g,dest)
        d=inspect_fixture(g,dest);d["Config"]["Entrypoint"]=["sh"]
        with self.assertRaises(res.ContractError):
            sb.assert_config(d,g,dest)
        for argv in ([],["--flag"],[1],["python",""],"python"):
            with self.assertRaises(res.ContractError):
                sb.command(argv)

class SupervisorTests(ProjectFixture,unittest.TestCase):
    @unittest.skipIf(sys.platform=="win32","POSIX nonblocking pipe transport")
    def test_transport_and_bounds(self):
        d=sb.Duplex()
        for bad in (None,b"",b"a"*65537):
            with self.assertRaises(res.ContractError):
                d.send(bad)
        d.send(b"hello\n");d.close_input()
        with self.assertRaises(res.ContractError):
            d.send(b"a")
        with self.assertRaises(res.ContractError):
            d.receive(2)
        p=subprocess.Popen([sys.executable,"-c","import sys; print(sys.stdin.readline().strip()); print('not protocol',file=sys.stderr)"],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            status,count=sb.drain(p,time.monotonic()+5,1024,lambda:False,d)
            self.assertEqual(status,"exited")
            self.assertEqual(d.receive(),b"hello\n")
            self.assertGreater(count,6)
        finally:
            p.kill() if p.poll() is None else None
            p.wait()
            for stream in (p.stdin,p.stdout,p.stderr):stream.close()
        for code,limit,cancel,expected in (("print('a'*5000)",100,False,"output_limit"),
                ("import time;time.sleep(3)",100,True,"cancelled"),
                ("import time;time.sleep(3)",100,False,"timed_out")):
            with subprocess.Popen([sys.executable,"-c",code],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
                self.assertEqual(sb.drain(p,time.monotonic()+0.4,limit,lambda:cancel)[0],expected)
                if p.poll() is None:p.kill()
        q=sb.Duplex()
        for _ in range(16):q.send(b"a")
        with self.assertRaises(res.ContractError):q.send(b"a")
    def test_supervisor_mock_daemon_and_recovery(self):
        self.private_test_state()
        if sys.platform == "win32":
            def completed(proc, *args, **kwargs):
                stdout, stderr = proc.communicate(timeout=5)
                return "exited", len(stdout) + len(stderr)
            stub = patch.object(sb, "drain", side_effect=completed)
            stub.start()
            self.addCleanup(stub.stop)
        state=self.parent/"state"
        class Fake:
            def __init__(self,state):self.name=None
            def info(self,g,timeout=15):self.g=g;return {"image":g.image}
            def require(self,args,timeout=15):
                self.name=args[args.index("--name")+1]
                self.snapshot=state/self.name/"source"
                return b"id"
            def inspect(self,name,timeout=10):return inspect_fixture(self.g,self.snapshot)
            def start(self,name,interactive=False):
                return subprocess.Popen([sys.executable,"-c","print('fixture')"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            def cleanup(self,name,seconds):return True
        record=sb.execute(self.root,state,parse(),Role.EXPLORER,["python"],docker_factory=Fake)
        self.assertEqual(record["outcome"],"completed")
        self.assertTrue(record["cleanup_confirmed"])
        self.assertFalse(record["authorized"])
        self.assertFalse((state/record["name"]/"source").exists())
        self.assertEqual(sb.recover(self.root,state,docker_factory=Fake)["runs"],[])
        class Unclean(Fake):
            def cleanup(self,name,seconds):return False
        record=sb.execute(self.root,state,parse(),Role.EXPLORER,["python"],docker_factory=Unclean)
        self.assertEqual(record["state"],"cleanup_pending")
        self.assertFalse(record["cleanup_confirmed"])
        self.assertTrue(sb.recover(self.root,state,docker_factory=Fake)["runs"])
        result=sb.recover(self.root,state,apply=True,docker_factory=Fake)
        self.assertEqual(result["runs"][0]["state"],"closed")
        self.assertFalse((state/record["name"]/"source").exists())

    def test_admission_limit_and_pending_recovery(self):
        self.private_test_state()
        state=sb.init_state(self.root,self.parent/"state")
        maximum=sb.limits(state)
        self.assertEqual(maximum["max_runs"],2)
        path=state/"limits.json"
        path.write_text(json.dumps({**maximum,"max_runs":1}))
        first=state/("aet-"+"a"*32)
        second=state/("aet-"+"b"*32)
        record={"version":1,"name":first.name,"state":"running","cleanup_confirmed":False}
        with sb.admit(state,first,parse(),record):
            self.assertEqual(sb.reservations(state)["max_runs"],1)
            with self.assertRaisesRegex(res.ContractError,"Aggregate"):
                with sb.admit(state,second,parse(),{"version":1}):pass
        with self.assertRaisesRegex(res.ContractError,"Unreconciled"):
            sb.reservations(state)
        record.update(state="closed",cleanup_confirmed=True)
        sb.save(first/"run.json",record)
        self.assertEqual(sb.reservations(state)["max_runs"],0)
        path.write_text(json.dumps({**maximum,"max_runs":999}))
        with self.assertRaises(res.ContractError):sb.limits(state)
        path.write_text("[]")
        with self.assertRaises(res.ContractError):sb.limits(state)
    @unittest.skipIf(sys.platform=="win32","POSIX pipe selector")
    def test_watchdog_lease_and_deadline(self):
        import os
        from aet.sandbox_watchdog import wait_trigger,main
        r,w=os.pipe()
        try:
            with os.fdopen(r,"rb",closefd=False) as read:
                self.assertEqual(wait_trigger(read,time.monotonic()+0.05),"deadline")
                os.close(w);w=None
                self.assertEqual(wait_trigger(read,time.monotonic()+1),"lease_closed")
        finally:
            os.close(r)
            if w is not None:os.close(w)
        self.assertEqual(main([]),2)
        self.assertEqual(main([str(self.parent),"bad","1","10"]),2)

class SupervisorReceiptTests(ProjectFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.private_test_state()
        self.state=self.parent/"state"

    def test_startup_resource_exit_and_cleanup_faults(self):
        from unittest.mock import Mock
        from aet.verification import receipt
        for state, expected in (({"Running":True},"error"), ({"Running":False,"ExitCode":"0"},"error"),
                                ({"Running":False,"ExitCode":1},"failed"),
                                ({"Running":False,"ExitCode":137,"OOMKilled":True},"oom"),
                                ({"Error":"synthetic"},"error"), ({"Status":"created"},"error"),
                                ({"OOMKilled":None},"error"), ({"Error":None},"error"),
                                ({},"error")):
            with self.subTest(state=state):
                backend=Mock()
                effective=sp.effective(parse(),self.bundle,Role.EXPLORER)
                def inspect(name,timeout):
                    result=inspect_fixture(effective,self.state/name/"source")
                    result["State"].update(state)
                    return result
                backend.inspect.side_effect=inspect
                backend.info.return_value={"image":effective.image,"runtime":effective.runtime}
                backend.cleanup.return_value=True
                backend.start.return_value.poll.return_value=0
                backend.start.return_value.wait.return_value=0 if state else 1
                with patch.object(sb,"drain",return_value=("exited",0)):
                    r=sb.execute(self.root,self.state,parse(),Role.EXPLORER,["python"],
                                 docker_factory=lambda state:backend)
                self.assertEqual(r["outcome"],expected)
                self.assertTrue(r["cleanup_confirmed"])
                self.assertEqual(receipt(r)["image"],effective.image)
                if state.get("Error"):
                    self.assertTrue(r["startup_error"])

    def test_runtime_mismatch_and_expired_run_deadline_prevent_create(self):
        from unittest.mock import Mock
        for options, outcome in (({"run_deadline": time.monotonic() - 1}, "timed_out"),
                                 ({"expected_runtime_sha256": "sha256:" + "1"*64}, "error")):
            backend = Mock()
            backend.info.return_value = {"runtime": "runsc", "runtime_sha256": "sha256:" + "2"*64}
            backend.cleanup.return_value = True
            record = sb.execute(self.root, self.state, parse({**grant_dict(), "runtime": "runsc"}),
                                Role.EXPLORER, ["x"], docker_factory=lambda state: backend, **options)
            self.assertEqual(record["outcome"], outcome)
            self.assertTrue(record["cleanup_confirmed"])
            backend.require.assert_not_called()
            backend.start.assert_not_called()

    def test_expiry_before_create_leaves_no_uncertain_reservation(self):
        from unittest.mock import Mock
        from types import SimpleNamespace
        clock = SimpleNamespace(now=0)
        clock.monotonic = lambda: clock.now
        backend = Mock()
        def info(*args, **kwargs):
            clock.now = 2
            return {}
        backend.info.side_effect = info
        backend.cleanup.return_value = True
        with patch.object(sb, "time", clock):
            for _ in range(2):
                clock.now = 0
                record = sb.execute(self.root, self.state, parse(), Role.EXPLORER, ["x"],
                                    docker_factory=lambda state: backend, run_deadline=1)
                self.assertEqual(record["outcome"], "timed_out")
                self.assertFalse(record["create_uncertain"])
                self.assertEqual(record["state"], "closed")
                self.assertTrue(record["cleanup_confirmed"])
        backend.require.assert_not_called()

    def test_cancelled_probe_remains_cancelled_when_watchdog_expires(self):
        from unittest.mock import Mock
        effective = sp.effective(parse(), self.bundle, Role.EXPLORER)
        for interrupted in (True, False):
            backend = Mock()
            factory = Mock(return_value=backend)
            backend.info.return_value = {}
            backend.inspect.side_effect = lambda name, timeout: inspect_fixture(effective, self.state/name/"source")
            backend.start.return_value.poll.return_value = 0
            watch = Mock()
            watch.proc.poll.return_value = None
            watch.finish.return_value = {"trigger": "deadline", "cleanup_confirmed": True}
            def drain(proc, deadline, limit, stop, *args):
                if interrupted:
                    raise KeyboardInterrupt
                self.assertTrue(stop())
                return "cancelled", 0
            with self.subTest(interrupted=interrupted), patch.object(sb, "Docker", factory), \
                    patch("aet.sandbox_host.reserve"), patch("aet.sandbox_host.release") as release, \
                    patch("aet.sandbox_watchdog.Watchdog", return_value=watch), patch.object(sb, "drain", drain):
                record = sb.execute(self.root, self.state, parse(), Role.EXPLORER, ["x"],
                                    docker_factory=factory, cancelled=Mock(side_effect=[False, True]))
                self.assertEqual(record["outcome"], "cancelled")
                self.assertEqual(record["state"], "closed")
                release.assert_called_once()

    def test_cancelled_before_start_and_failed_creation(self):
        from unittest.mock import Mock
        effective=sp.effective(parse(),self.bundle,Role.EXPLORER)
        backend=Mock()
        backend.info.return_value={"image":effective.image,"runtime":effective.runtime}
        backend.inspect.side_effect=lambda name,timeout:inspect_fixture(effective,self.state/name/"source")
        backend.cleanup.return_value=True
        opts=dict(docker_factory=lambda state:backend)
        r=sb.execute(self.root,self.state,parse(),Role.EXPLORER,["x"],cancelled=lambda:True,**opts)
        self.assertEqual(r["outcome"],"cancelled")
        backend.start.assert_not_called()
        backend.require.side_effect=OSError("ambiguous creation")
        r=sb.execute(self.root,self.state,parse(),Role.EXPLORER,["x"],**opts)
        self.assertEqual(r["state"],"cleanup_pending")
        self.assertTrue(r["create_uncertain"])
        self.assertFalse(r["cleanup_confirmed"])
        with self.assertRaises(res.ContractError):
            sb.execute(self.root,self.state,parse(),Role.EXPLORER,["x"],**opts)
        reports=sb.recover(self.root,self.state,apply=True,**opts)["runs"]
        self.assertTrue(reports[0]["cleanup_confirmed"])

    def test_approval_mismatches_and_unsupported_capabilities(self):
        from unittest.mock import Mock
        factory=Mock()
        for option in ({"expected_manifest":"different"},{"expected_grant":"different"},{"export":True},
                       {"environment_lock":{}},{"sidecars":[{}]}):
            with self.subTest(option=option),self.assertRaises(res.ContractError):
                sb.execute(self.root,self.state,parse(),Role.EXPLORER,["x"],docker_factory=factory,**option)
        r=sb.execute(self.root,self.state,parse(),Role.EXPLORER,["x"],docker_factory=factory,expected_snapshot="different")
        self.assertEqual(r["outcome"],"error")
        self.assertTrue(r["cleanup_confirmed"])
        factory.assert_not_called()
