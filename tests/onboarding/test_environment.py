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
        with patch("aet.environment.plan",return_value=spec),patch("aet.environment.sandbox.execute",return_value={"outcome":"completed","cleanup_confirmed":True,"snapshot":spec["snapshot_sha256"],"grant_sha256":spec["grant_sha256"],"environment_lock_sha256":spec["environment_lock"]["lock_sha256"],"backend":{"image":spec["image"],"runtime":spec["runtime"]}}) as execute:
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
        self.assertEqual(mock.routes(json.dumps({"routes":routes}).encode()),[{"path":"/items","method":"GET","responses":[{"status":200,"body":{"items":[]},"delay_ms":0}]}])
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

    def test_sidecar_controller_and_cleanup(self):
        from aet import environment_sidecars as side
        from unittest.mock import Mock
        from types import SimpleNamespace
        from tempfile import TemporaryDirectory
        g=dataclasses.replace(self.g,memory_mib=512,disk_mib=256,cpu_millicores=1000,pids=128)
        services=[{"id":"db","adapter":"postgres"},{"id":"sql","adapter":"sqlite"},{"id":"cache","adapter":"redis"}]
        main,grants=side.allocation(g,services)
        self.assertEqual(len(grants),2)
        self.assertEqual(side.allocation(g,[]),(g,[]))
        backend=Mock()
        backend.inspect.side_effect=[{"Id":"a"*64},{"State":{"Running":True}},{"Id":"b"*64},{"State":{"Running":True}}]
        watchdog=Mock();watchdog.proc.poll.return_value=None
        with patch("aet.sandbox.assert_config") as check:
            main,net,desc=side.start(backend,"aet-fixture",g,services,lambda:20,watchdog)
        self.assertEqual(net,"container:"+"a"*64)
        self.assertEqual(check.call_count,2)
        self.assertEqual(len(desc),2)
        self.assertIn("--network=none",backend.require.call_args_list[0].args[0])
        self.assertIn("--network=container:"+"a"*64,backend.require.call_args_list[2].args[0])
        watchdog.proc.poll.return_value=1
        with self.assertRaises(res.ContractError):side.start(backend,"aet-fixture",g,services,lambda:20,watchdog)
        watchdog.proc.poll.return_value=None
        for info in ({"Id":"invalid"},{"Id":"a"*64}):
            backend.inspect.side_effect=[info,{"State":{"Running":info["Id"]=="invalid"}}]
            with patch("aet.sandbox.assert_config"),self.assertRaises(res.ContractError):
                side.start(backend,"aet-fixture",g,services,lambda:20,watchdog)
        with TemporaryDirectory() as tmp:
            state=Path(tmp);run="aet-fixture";(state/run).mkdir()
            journal=state/run/"run.json"
            journal.write_text(json.dumps({"sidecars":side.names(run,desc)}))
            backend.cleanup.return_value=True
            self.assertTrue(side.group_cleanup(backend,run,state,10))
            self.assertEqual([c.args[0] for c in backend.cleanup.call_args_list[-3:]],[run,run+"-svc-1",run+"-svc-0"])
            backend.cleanup.return_value=False
            self.assertFalse(side.group_cleanup(backend,run,state,10))
            self.assertFalse(side.group_cleanup(backend,run,state,0))
            journal.write_text(json.dumps({"sidecars":["unrelated"]}))
            with self.assertRaises(res.ContractError):side.group_cleanup(backend,run,state,10)

    def test_compose_and_mock_plans(self):
        self.g=dataclasses.replace(self.g,memory_mib=512,disk_mib=256,cpu_millicores=1000,pids=128,
                                   files=(*self.g.files,"compose.json","mock.json"))
        service=self.bundle["environment"]["services"]["value"][0]
        service.update(adapter="compose",config="compose.json",bindings=[])
        self.bundle["policy"]["environment_allowlist"]["value"]=["HTTP_MOCK_URL"]
        doc={"services":{"mock":{"image":self.g.image,"x-aet-adapter":"http-mock",
             "x-aet-bindings":[{"output":"base-url","environment_variable":"HTTP_MOCK_URL"}],"x-aet-config":"mock.json"}}}
        (self.root/"compose.json").write_text(json.dumps(doc))
        (self.root/"mock.json").write_text(json.dumps({"routes":[{"path":"/items","status":200,"body":{"items":[]}}]}))
        with patch("aet.environment.project.load",return_value=self.bundle),patch("aet.environment.project.drift",return_value={"changes":[]}):
            spec=e.plan(self.root,self.g,"full","sidecars")
            self.assertEqual(spec["services"][0]["routes"][0]["path"],"/items")
            with patch("aet.environment.sandbox.execute",return_value={"outcome":"completed","cleanup_confirmed":True,"snapshot":spec["snapshot_sha256"],"grant_sha256":spec["grant_sha256"],"environment_lock_sha256":spec["environment_lock"]["lock_sha256"],"backend":{"image":spec["image"],"runtime":spec["runtime"]},"observed_services":[{"id":s["id"],"image":s.get("image") or spec["image"],"runtime":spec["runtime"],"readiness":"process-started"} for s in spec["services"]]}) as execute:
                self.assertTrue(e.run(self.root,self.parent/"state",self.g,"full",spec["plan_sha256"],"sidecars")["clean"])
                self.assertTrue(execute.call_args.kwargs["argv_factory"]([]))
            self.g=dataclasses.replace(self.g,files=tuple(p for p in self.g.files if p!="mock.json"))
            with self.assertRaises(res.ContractError):e.plan(self.root,self.g,"full","sidecars")

    def test_operator_registry(self):
        from aet.environment_registry import parse as registry,load,render
        image="sha256:"+"b"*64
        profile={"image":image,"argv":["/usr/local/bin/python","-m","http.server","{port}"],
                 "port":18080,"probe":{"kind":"http","path":"/"},"bindings":{"base-url":{"variable":"HTTP_MOCK_URL","value":"http://127.0.0.1:{port}"}},
                 "resources":{"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":96}}
        def doc(p):return json.dumps({"version":1,"profiles":[p]}).encode()
        self.assertEqual(registry(doc(profile))[image],profile)
        for k,v in (("image","latest"),("argv",["sh"]),("argv",["/bin/echo","{secret}"]),("port",80),
                    ("probe",{"kind":"http","path":"http://host"}),("bindings",{"base-url":{"variable":"PATH","value":"bad"}}),
                    ("resources",{**profile["resources"],"disk_mib":512})):
            with self.assertRaises(res.ContractError):registry(doc({**profile,k:v}))
        self.assertEqual(render("http://x:{port}/{password}",18080,"test"),"http://x:18080/test")
        self.assertEqual(render("{run_secret}",18080,"test","shared"),"shared")
        self.assertEqual(len(render("{anon_key}",18080,"test","shared").split(".")),3)
        path=self.parent/"registry.json";path.write_bytes(doc(profile))
        self.assertEqual(load(path,self.root)[image],profile)
        with self.assertRaises(res.ContractError):load(self.root/"registry.json",self.root)
        self.g=dataclasses.replace(self.g,memory_mib=512,disk_mib=256,cpu_millicores=1000,pids=128)
        service=self.bundle["environment"]["services"]["value"][0]
        service.update(adapter="docker",image=image,bindings=[{"output":"base-url","environment_variable":"HTTP_MOCK_URL"}])
        self.bundle["policy"]["environment_allowlist"]["value"]=["HTTP_MOCK_URL"]
        with patch("aet.environment.project.load",return_value=self.bundle),patch("aet.environment.project.drift",return_value={"changes":[]}):
            with self.assertRaises(res.ContractError):e.plan(self.root,self.g,"full","sidecars")
            result=e.plan(self.root,self.g,"full","sidecars",path)
            self.assertEqual(result["services"][0]["profile"],profile)
            with self.assertRaises(res.ContractError):e.plan(self.root,self.g,"full","local",path)

    def test_stateful_mock_contract_and_http(self):
        import threading
        import urllib.request,urllib.error
        from aet.environment_mock import routes
        from aet.environment_mock_worker import make_mock
        r={"path":"/items","method":"POST","responses":[{"status":503,"body":{"retry":True}},{"status":200,"body":{"ok":True},"delay_ms":10}]}
        for bad in ({**r,"method":"CONNECT"},{**r,"responses":[]},{**r,"responses":[{"status":204,"body":None}]},
                    {**r,"responses":[{"status":200,"body":{},"delay_ms":1001}]},{**r,"responses":[{"status":200,"body":{},"delay_ms":True}]}):
            with self.assertRaises(res.ContractError):routes(json.dumps({"routes":[bad]}).encode())
        spec=routes(json.dumps({"routes":[r]}).encode())
        server=make_mock(0,spec)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        url=f"http://127.0.0.1:{server.server_port}/items"
        try:
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(urllib.request.Request(url,data=b"{}"),timeout=2)
            self.assertEqual(err.exception.code,503)
            err.exception.close()
            for _ in range(2):
                with urllib.request.urlopen(urllib.request.Request(url,data=b"{}"),timeout=2) as reply:self.assertEqual(json.load(reply),{"ok":True})
            with self.assertRaises(urllib.error.HTTPError) as err:urllib.request.urlopen(url,timeout=2)
            self.assertEqual(err.exception.code,404)
            err.exception.close()
        finally:server.shutdown();server.server_close();thread.join(timeout=2)
