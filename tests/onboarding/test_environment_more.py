import dataclasses
import io
import json
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock,patch
from aet import environment_registry as reg,environment_sidecars as side,sandbox as sb,environment_mock as mock
from contracts import res
from test_sandbox import ProjectFixture,parse

class MoreEnvironmentTests(ProjectFixture,unittest.TestCase):
    def profile(self):
        return {"image":"sha256:"+"c"*64,"argv":["/bin/server","{port}"],"port":18000,
                "probe":{"kind":"tcp","path":None},"bindings":{"url":{"variable":"SERVICE_URL","value":"http://127.0.0.1:{port}"}},
                "resources":{"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":96},"environment":{"APP_PASSWORD":"{password}"}}
    def test_registry_strict_and_descriptors(self):
        p=self.profile()
        def pack(x):return json.dumps({"version":1,"profiles":x}).encode()
        for bad in ([],{"version":2,"profiles":[]},{"version":1,"profiles":{}},{"version":1,"profiles":[{}]}):
            with self.assertRaises(res.ContractError):reg.parse(json.dumps(bad).encode())
        for key,value in (("bindings",{}),("bindings",{"BAD":{}}),("bindings",{"url":{"variable":"SERVICE_URL","value":"{bad}"}}),
                          ("resources",{}),("environment",[]),("environment",{"LD_PRELOAD":"x"}),("environment",{"APP_PASSWORD":"{bad}"}),
                          ("probe",{"kind":"tcp","path":"/bad"})):
            with self.assertRaises(res.ContractError):reg.parse(pack([{**p,key:value}]))
        with self.assertRaises(res.ContractError):reg.parse(pack([p,p]))
        service={"id":"one","adapter":"docker","image":p["image"],"profile":reg.parse(pack([p]))[p["image"]]}
        desc=side.descriptors([service])
        self.assertEqual(desc[0]["bindings"]["url"],"http://127.0.0.1:18000")
        with self.assertRaises(res.ContractError):side.descriptors([service,{**service,"id":"two"}])
        g=dataclasses.replace(parse(),memory_mib=512,cpu_millicores=1000,pids=128,disk_mib=256)
        main,children=side.allocation(g,[service])
        self.assertEqual(children[0].image,p["image"])
        backend=Mock();backend.inspect.side_effect=[{"Id":"a"*64},{"State":{"Running":True}}]
        watchdog=Mock();watchdog.proc.poll.return_value=None
        with patch("aet.sandbox.assert_config") as check:
            side.start(backend,"aet-fixture",g,[service],lambda:20,watchdog)
        self.assertTrue(backend.info.called)
        self.assertIn("APP_PASSWORD=",next(x for x in backend.require.call_args_list[0].args[0] if x.startswith("APP_PASSWORD=")))
        self.assertIn("APP_PASSWORD",check.call_args.kwargs["environment"])
    def test_mock_aggregate_and_response_contract(self):
        for value in ({"path":"/x","status":200,"body":{},"extra":1},{"path":"/x","responses":[{"status":200}]}):
            with self.assertRaises(res.ContractError):mock.routes(json.dumps({"routes":[value]}).encode())
        value={"routes":[{"path":f"/x{i}","status":200,"body":"a"*3000} for i in range(8)]}
        with self.assertRaises(res.ContractError):mock.routes(json.dumps(value).encode())
    @unittest.skipIf(sys.platform=="win32","POSIX pipe selector")
    def test_diagnostic_drain(self):
        proc=subprocess.Popen([sys.executable,"-c","import sys;print('out');print('err',file=sys.stderr)"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        chunks=[]
        try:
            status,count=sb.drain(proc,time.monotonic()+5,1024,lambda:False,diagnostic=chunks.append)
            self.assertEqual(status,"exited")
            self.assertIn(b"out",b"".join(chunks));self.assertIn(b"err",b"".join(chunks))
        finally:
            proc.wait(timeout=5);proc.stdout.close();proc.stderr.close()
