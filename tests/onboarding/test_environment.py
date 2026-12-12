import copy
import dataclasses
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from aet import environment as e,project,sandbox_policy as sp
from contracts import res
from test_sandbox import ProjectFixture,parse

class EnvironmentPlanTests(ProjectFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.bundle=res.load_bundle(Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project")
        def val(d,k,v):self.bundle[d][k]["value"]=v
        val("environment","runtimes",[])
        s=self.bundle["environment"]["services"]["value"][0]
        s["image"]=None
        val("environment","setup",[])
        val("environment","migrations",[])
        val("policy","environment_allowlist",["DATABASE_URL"])
        val("policy","writable_paths",["src"])
        for c in self.bundle["verification"]["checks"]["value"]:
            c["command"].update(cwd="src",argv=["python","main.py"],timeout_seconds=20)
            c["runtime_ids"]=[]
        self.g=parse()
    def make(self,mode="full"):
        with patch("aet.environment.project.load",return_value=self.bundle),patch("aet.environment.project.drift",return_value={"changes":[]}):
            return e.plan(self.root,self.g,mode)
    def test_plan_and_scope(self):
        quick=self.make("quick");full=self.make()
        self.assertEqual(quick["services"],[])
        self.assertEqual([s["id"] for s in full["services"]],["postgres"])
        self.assertEqual([s["id"] for s in full["steps"]],["unit","integration"])
        self.assertEqual(full,self.make())
        self.assertFalse(full["authorized"])
        (self.root/"src/main.py").write_text("changed")
        self.assertNotEqual(full["plan_sha256"],self.make()["plan_sha256"])
        with self.assertRaises(res.ContractError):self.make("bad")
    def test_service_dependencies(self):
        a={"id":"a","depends_on":[]};b={"id":"b","depends_on":["a"]}
        self.assertEqual(e.ordered_services([b,a],{"b"}),[a,b])
        for items,selected in (([a],{"missing"}),([{"id":"a","depends_on":["a"]}],{"a"})):
            with self.assertRaises(res.ContractError):e.ordered_services(items,selected)
    def test_unsupported_service_and_policy(self):
        before=copy.deepcopy(self.bundle)
        for field,value in (("adapter","compose"),("adapter","supabase"),("image","postgres:16"),
                            ("lifecycle","external-test"),("config","compose.yaml"),("secret_refs",["prod"]),
                            ("bindings",[{"output":"connection-url","environment_variable":"PATH"}])):
            self.bundle=copy.deepcopy(before)
            self.bundle["environment"]["services"]["value"][0][field]=value
            with self.assertRaises(res.ContractError):self.make()
        self.bundle=copy.deepcopy(before)
        self.bundle["environment"]["secrets"]["value"]=[{"id":"secret"}]
        with self.assertRaises(res.ContractError):self.make()
        self.bundle=copy.deepcopy(before)
        self.bundle["environment"]["seed"]["status"]="unknown"
        with self.assertRaises(res.ContractError):self.make()
        self.bundle=copy.deepcopy(before)
        self.bundle["verification"]["checks"]["value"]=[]
        with self.assertRaises(res.ContractError):self.make()
    def test_command_and_lockfile_rejections(self):
        c=self.bundle["verification"]["checks"]["value"][0]["command"]
        for cwd,timeout in (("outside",20),("src",31),("../bad",20)):
            c.update(cwd=cwd,timeout_seconds=timeout)
            with self.assertRaises(res.ContractError):self.make()
        c.update(cwd="src",timeout_seconds=20)
        runtime={"id":"node","kind":"node","version":"22.14.0","package_manager":{"name":"npm","version":"10.9.2","lockfile":"src/package-lock.json"}}
        self.bundle["environment"]["runtimes"]["value"]=[runtime]
        with self.assertRaises(res.ContractError):self.make()
        (self.root/"src/package-lock.json").write_text("{}")
        self.g=dataclasses.replace(self.g,files=(*self.g.files,"src/package-lock.json"))
        self.assertEqual(self.make()["runtimes"][0]["manager"],"npm")
        self.g=dataclasses.replace(self.g,writable=())
        with self.assertRaises(res.ContractError):self.make()
        self.g=dataclasses.replace(self.g,writable=("src",))
        self.bundle["environment"]["runtimes"]["value"]=[runtime,runtime]
        with self.assertRaises(res.ContractError):self.make()
    def test_run_requires_exact_digest(self):
        spec=self.make()
        with patch("aet.environment.plan",return_value=spec),patch("aet.environment.sandbox.execute",return_value={"outcome":"completed","cleanup_confirmed":True}) as execute:
            with self.assertRaises(res.ContractError):e.run(self.root,self.parent/"state",self.g,"full","sha256:"+"0"*64)
            execute.assert_not_called()
            result=e.run(self.root,self.parent/"state",self.g,"full",spec["plan_sha256"])
            self.assertTrue(result["clean"])
            self.assertFalse(result["authorized"])
            self.assertEqual(execute.call_args.kwargs["expected_manifest"],spec["manifest_sha256"])
            self.assertEqual(execute.call_args.kwargs["expected_snapshot"],spec["snapshot_sha256"])
            execute.return_value={"outcome":"failed","cleanup_confirmed":True}
            self.assertFalse(e.run(self.root,self.parent/"state",self.g,"full",spec["plan_sha256"])["clean"])

    def test_sidecar_plan_and_config(self):
        from aet import environment_sidecars as side, environment_mock as mock
        self.g=dataclasses.replace(self.g,memory_mib=512,disk_mib=256,cpu_millicores=1000,pids=128)
        with patch("aet.environment.project.load",return_value=self.bundle),patch("aet.environment.project.drift",return_value={"changes":[]}):
            p=e.plan(self.root,self.g,"full","sidecars")
            self.assertEqual(p["topology"],"sidecars")
            main,children=side.allocation(self.g,p["services"])
            self.assertEqual(main.memory_mib+sum(g.memory_mib for g in children),self.g.memory_mib)
            self.assertEqual(main.disk_mib+sum(g.disk_mib for g in children),self.g.disk_mib)
            with self.assertRaises(res.ContractError):side.allocation(dataclasses.replace(self.g,runtime="runsc"),p["services"])
            with self.assertRaises(res.ContractError):side.allocation(parse(),p["services"])
            with self.assertRaises(res.ContractError):e.plan(self.root,self.g,"full","bad")
        routes=[{"path":"/items","status":200,"body":{"items":[]}}]
        self.assertEqual(mock.routes(json.dumps({"routes":routes}).encode()),routes)
        for bad in ([],{"routes":None},{"routes":[{}]},{"routes":[{**routes[0],"path":"/health"}]},
                    {"routes":[{**routes[0],"status":302}]},{"routes":routes*2},{"routes":[{**routes[0],"body":"a"*5000}]}):
            with self.assertRaises(res.ContractError):mock.routes(json.dumps(bad).encode())
        d=side.descriptors(p["services"])
        self.assertEqual(d[0]["kind"],"postgres")
        self.assertNotEqual(d[0]["password"],side.descriptors(p["services"])[0]["password"])
        self.assertEqual(side.names("aet-fixture",d),["aet-fixture-svc-0"])

    def test_compose_strict_subset(self):
        from aet.environment_compose import expand
        s={"image":self.g.image,"x-aet-adapter":"postgres","x-aet-bindings":[{"output":"connection-url","environment_variable":"DATABASE_URL"}]}
        value={"services":{"db":s}}
        self.assertEqual(expand(json.dumps(value).encode(),"stack",self.g.image)[0]["id"],"stack-db")
        for bad in ({"services":{"db":{**s,"privileged":True}}},
                    {"services":{"db":{**s,"volumes":["/:/host"]}}},
                    {"services":{"db":{**s,"image":"postgres:latest"}}},
                    {"services":{"db":{**s,"depends_on":["missing"]}}},
                    {"services":{"db":{**s,"ports":["5432:5432"]}}},
                    {"services":{"db":{**s,"build":"."}}},
                    {"services":{"db":{**s,"environment":{"TOKEN":"secret"}}}}):
            with self.assertRaises(res.ContractError):expand(json.dumps(bad).encode(),"stack",self.g.image)
