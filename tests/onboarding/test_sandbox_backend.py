"""Exercise daemon control and watchdog failure paths without a daemon."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch,Mock
from aet import sandbox as sb, sandbox_watchdog as wd
from contracts import res
from test_sandbox import ProjectFixture,parse

class BackendTests(ProjectFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.private_test_state()
        # All daemon calls are fakes in this suite, including Linux preflight.
        from types import SimpleNamespace
        platform = patch.object(sb, "sys", SimpleNamespace(platform="linux"))
        platform.start()
        self.addCleanup(platform.stop)

    def backend(self):
        state=sb.init_state(self.root,self.parent/"state")
        with patch("aet.sandbox.shutil.which",return_value="/usr/bin/docker"):
            return sb.Docker(state)
    def test_control_boundary(self):
        d=self.backend()
        with patch("aet.sandbox.subprocess.run",return_value=subprocess.CompletedProcess([],0,b"ok",b"")) as run:
            self.assertEqual(d.require(["info"]),b"ok")
            self.assertIn("unix:///var/run/docker.sock",run.call_args.args[0])
            self.assertNotIn("DOCKER_HOST",run.call_args.kwargs["env"])
        with patch.object(d,"call",return_value=subprocess.CompletedProcess([],1,b"",b"error")):
            with self.assertRaises(res.ContractError):d.require(["info"])
        with patch("aet.sandbox.shutil.which",return_value=None):
            with self.assertRaises(res.ContractError):sb.Docker(self.parent)
    def test_backend_preflight(self):
        d=self.backend();g=parse()
        info={"OSType":"linux","CgroupVersion":"2","CgroupDriver":"systemd","MemoryLimit":True,
              "SwapLimit":True,"CpuCfsQuota":True,"PidsLimit":True,
              "SecurityOptions":["name=seccomp,profile=builtin"],"Runtimes":{"runc":{}},
              "ServerVersion":"fixture"}
        image={"Id":g.image,"Os":"linux","Config":{"Volumes":None}}
        def responses(i=info,im=image):
            return [json.dumps(i).encode(),json.dumps([im]).encode()]
        with patch.object(d,"require",side_effect=responses()):
            self.assertEqual(d.info(g)["runtime"],"runc")
        from dataclasses import replace
        import hashlib
        runtime = self.parent / "fixture-runsc"
        runtime.write_bytes(b"reviewed runtime")
        runsc = replace(g, runtime="runsc")
        for location in (None, "runsc", str(self.parent), str(runtime)):
            config = {**info, "Runtimes": {"runsc": {"path": location}}}
            with self.subTest(path=location), patch.object(d, "require", side_effect=responses(config)):
                if location == str(runtime):
                    expected = "sha256:" + hashlib.sha256(runtime.read_bytes()).hexdigest()
                    self.assertEqual(d.info(runsc)["runtime_sha256"], expected)
                else:
                    with self.assertRaises(res.ContractError):
                        d.info(runsc)
        for key,value in (("OSType","windows"),("CgroupVersion","1"),("CgroupDriver","unknown"),
                          ("MemoryLimit",False),("SwapLimit",False),("CpuCfsQuota",False),
                          ("PidsLimit",False),("SecurityOptions",[]),("Runtimes",{})):
            with patch.object(d,"require",side_effect=responses({**info,key:value})):
                with self.assertRaises(res.ContractError):d.info(g)
        for im in ({**image,"Id":"wrong"},{**image,"Os":"windows"},{**image,"Config":{"Volumes":{"/data":{}}}}):
            with patch.object(d,"require",side_effect=responses(im=im)):
                with self.assertRaises(res.ContractError):d.info(g)
        with patch.object(d,"require",return_value=b'[{"State":{"Running":false}}]'):
            self.assertFalse(d.inspect("fixture")["State"]["Running"])
    def test_cleanup_only_matching_identity(self):
        d=self.backend()
        with patch.object(d,"require",side_effect=[b"id\n",b"id\n",b""]),patch.object(d,"call") as call:
            self.assertTrue(d.cleanup("fixture",1))
            self.assertEqual(call.call_args.args[0],["rm","-f","-v","id"])
        with patch.object(d,"require",side_effect=[b"id\n",b"other\n"]),patch.object(d,"call") as call:
            self.assertFalse(d.cleanup("fixture",1))
            call.assert_not_called()
        with patch.object(d,"require",side_effect=OSError):
            self.assertFalse(d.cleanup("fixture",1))
        with patch.object(d,"require",side_effect=[b"id\n",b"",b""]):
            self.assertTrue(d.cleanup("fixture",1))
    def test_watchdog_finish_observations(self):
        state=self.parent/"state";state.mkdir()
        name="aet-"+"a"*32
        (state/name).mkdir()
        proc=Mock();proc.stdin.closed=False;proc.returncode=0
        with patch("aet.sandbox_watchdog.subprocess.Popen",return_value=proc):
            watcher=wd.Watchdog(state,name,1,10)
        self.assertFalse(watcher.finish(1)["cleanup_confirmed"])
        watcher.path.write_text(json.dumps({"trigger":"deadline","cleanup_confirmed":True}))
        self.assertEqual(watcher.finish(1)["trigger"],"deadline")
        watcher.path.write_text("{}")
        self.assertFalse(watcher.finish(1)["cleanup_confirmed"])
        proc.wait.side_effect=subprocess.TimeoutExpired("fixture",1)
        self.assertFalse(watcher.finish(1)["cleanup_confirmed"])
