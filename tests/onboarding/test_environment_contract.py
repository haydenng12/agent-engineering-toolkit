import copy
import dataclasses
import json
import subprocess
import unittest
from unittest.mock import Mock,patch
from aet import environment as e, environment_contract as c, environment_backend as backend
from aet import environment_registry as reg,environment_sidecars as side,environment_compose as compose
from contracts import res
import test_environment as fixture_module

# Avoid inheriting the earlier suite; use its fixture methods only.
class ContractTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture_module.EnvironmentPlanTests("test_plan_and_scope")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.g=self.fixture.g
        self.spec=self.fixture.make()
    def test_lock_and_observation(self):
        spec=self.spec
        lock=spec["environment_lock"]
        self.assertEqual(c.validate_lock(lock),lock)
        self.assertEqual(lock["snapshot_sha256"],spec["snapshot_sha256"])
        self.assertEqual(lock["provenance"]["image_publisher"],"unverified")
        self.assertIn("environment_worker.py",lock["implementation"])
        self.assertFalse(c.negotiate(spec,backend.DockerBackend().capabilities())["authorized"])
        for bad in (None,{},dict(lock,version=True),dict(lock,commands_sha256="bad")):
            with self.assertRaises(res.ContractError):c.validate_lock(bad)
        outcome={"outcome":"completed","cleanup_confirmed":True,"snapshot":spec["snapshot_sha256"],
                 "grant_sha256":spec["grant_sha256"],"environment_lock_sha256":lock["lock_sha256"],
                 "backend":{"image":spec["image"],"runtime":spec["runtime"]}}
        self.assertTrue(c.observation(spec,outcome)["clean"])
        for altered in (dict(outcome,snapshot="bad"),dict(outcome,grant_sha256="bad"),dict(outcome,backend={}),
                        dict(outcome,cleanup_confirmed=False),dict(outcome,outcome="failed"),dict(outcome,environment_lock_sha256="bad")):
            self.assertFalse(c.observation(spec,altered)["clean"])
    def test_negotiation_no_fallback(self):
        caps=backend.DockerBackend().capabilities()
        for cap in (dataclasses.replace(caps,runtimes=()),dataclasses.replace(caps,topologies=()),
                    dataclasses.replace(caps,network_modes=()),dataclasses.replace(caps,storage_modes=()),
                    dataclasses.replace(caps,functional_probe=False)):
            with self.assertRaises(res.ContractError):c.negotiate(self.spec,cap)
        with self.assertRaises(res.ContractError):c.negotiate(dict(self.spec,runtime="runsc",topology="sidecars"),caps)
        alternative=Mock()
        alternative.capabilities.return_value=dataclasses.replace(caps,backend="fixture-backend")
        fixture=self.fixture
        with patch("aet.environment.project.load",return_value=fixture.bundle),patch("aet.environment.project.drift",return_value={"changes":[]}):
            other=e.plan(fixture.root,self.g,"full",backend=alternative)
            self.assertNotEqual(other["plan_sha256"],self.spec["plan_sha256"])
            self.assertEqual(other["environment_lock"]["backend"],"fixture-backend")
            with self.assertRaises(res.ContractError):e.run(fixture.root,fixture.parent/"state",self.g,"full",self.spec["plan_sha256"],backend=alternative)
            alternative.execute.assert_not_called()
            alternative.execute.return_value={"outcome":"failed","cleanup_confirmed":True}
            self.assertFalse(e.run(fixture.root,fixture.parent/"state",self.g,"full",other["plan_sha256"],backend=alternative)["clean"])
            alternative.execute.assert_called_once()
    def test_compose_alias_healthy_and_probe(self):
        image="sha256:"+"b"*64
        p={"image":image,"references":["mongo:7"],"argv":["/bin/server","{port}"],"port":18000,
           "probe":{"kind":"exec","path":None,"argv":["/bin/probe","{password}"]},
           "bindings":{"url":{"variable":"MONGO_URL","value":"mongodb://127.0.0.1:{port}"}},
           "resources":{"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":96}}
        registry=reg.parse(json.dumps({"version":1,"profiles":[p]}).encode())
        other="sha256:"+"c"*64
        p2={**p,"image":other,"references":["app:1"],"port":18001}
        registry=reg.parse(json.dumps({"version":1,"profiles":[p,p2]}).encode())
        doc={"services":{"db":{"image":"mongo:7"},"app":{"image":"app:1","depends_on":{"db":{"condition":"service_healthy"}}}}}
        children=compose.expand(json.dumps(doc).encode(),"stack",self.g.image,registry)
        self.assertEqual(children[1]["depends_on"],["stack-db"])
        self.assertEqual(children[0]["image"],image)
        self.assertEqual(children[0]["bindings"],[{"output":"url","environment_variable":"MONGO_URL"}])
        for cond in ("service_started","service_completed_successfully"):
            doc["services"]["app"]["depends_on"]["db"]["condition"]=cond
            with self.assertRaises(res.ContractError):compose.expand(json.dumps(doc).encode(),"stack",self.g.image,registry)
        doc["services"]["app"]["depends_on"]["db"]["condition"]="service_healthy"
        registry[image]["probe"]={"kind":"tcp","path":None}
        with self.assertRaises(res.ContractError):compose.expand(json.dumps(doc).encode(),"stack",self.g.image,registry)
        for bad in ({**p,"references":["mongo:7","mongo:7"]},{**p,"probe":{"kind":"exec","path":None,"argv":["relative"]}},
                    {**p,"probe":{"kind":"tcp","path":None,"argv":["/bin/probe"]}}):
            with self.assertRaises(res.ContractError):reg.parse(json.dumps({"version":1,"profiles":[bad]}).encode())
        desc={"port":18000,"password":"test","run_secret":"secret","profile":p}
        daemon=Mock();watchdog=Mock();watchdog.proc.poll.return_value=None
        daemon.inspect.return_value={"State":{"Running":True}}
        daemon.probe.side_effect=[False,True]
        with patch("aet.environment_sidecars.time.sleep"):
            side.functional_ready(daemon,"fixture",desc,lambda:20,watchdog)
        self.assertEqual(daemon.probe.call_count,2)
        self.assertEqual(daemon.probe.call_args.args,("fixture",["/bin/probe","test"]))
        daemon.probe.side_effect=subprocess.TimeoutExpired("probe",1)
        with self.assertRaises(subprocess.TimeoutExpired):side.functional_ready(daemon,"fixture",desc,lambda:20,watchdog)
        watchdog.proc.poll.return_value=1
        with self.assertRaises(res.ContractError):side.functional_ready(daemon,"fixture",desc,lambda:20,watchdog)
        watchdog.proc.poll.return_value=None
        daemon.inspect.return_value={"State":{"Running":False}}
        with self.assertRaises(res.ContractError):side.functional_ready(daemon,"fixture",desc,lambda:20,watchdog)
        with self.assertRaises(res.ContractError):side.functional_ready(daemon,"fixture",desc,lambda:0,watchdog)
