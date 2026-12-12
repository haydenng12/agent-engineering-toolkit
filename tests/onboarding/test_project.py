import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aet import project, adapters, cli
from contracts import res

class ProjectTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name).resolve()
    def write(self, name, content):
        p=self.root/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(content,encoding="utf-8")
    def node(self):
        self.write("app/package.json",json.dumps({"name":"demo","packageManager":"npm@10.9.2","scripts":{"test:unit":"exit 0","test:integration":"exit 1"}}))
        self.write("app/.node-version","22.14.0")
        self.write("app/package-lock.json","{}")
    def test_bounded_discovery_and_inference(self):
        self.node()
        self.write("private/package.json","not valid JSON")
        p=project.discover(self.root,["app"])
        self.assertEqual(len(p["sources"]),3)
        self.assertEqual(p["bundle"]["environment"]["runtimes"]["status"],"inferred")
        self.assertEqual(p["bundle"]["verification"]["checks"]["value"][0]["profiles"],["quick","full"])
        self.assertEqual(p["bundle"]["environment"]["services"]["status"],"unknown")
        self.assertFalse(p["authorized"])
        self.assertFalse(project.discover(self.root)["hints"])
    def test_init_dry_run_and_existing_readme(self):
        self.write("README.md","# Mine\r\nKeep this.\r\n")
        self.write("AGENTS.md","my instructions")
        raw=(self.root/"README.md").read_bytes()
        proposal=project.discover(self.root)
        self.assertFalse(project.initialize(self.root,proposal)["applied"])
        self.assertFalse((self.root/".engineering").exists())
        self.assertTrue(project.initialize(self.root,proposal,apply=True)["applied"])
        self.assertTrue((self.root/"README.md").read_bytes().startswith(raw))
        self.assertEqual((self.root/"AGENTS.md").read_text(),"my instructions")
        self.assertFalse(project.sync_docs(self.root)["changed"])
        with self.assertRaises(res.ContractError):
            project.initialize(self.root,proposal,apply=True)
    def test_rollback_on_readme_failure(self):
        self.write("README.md","existing")
        proposal=project.discover(self.root)
        with patch("aet.project.atomic_write",side_effect=OSError("simulated")):
            with self.assertRaises(OSError):
                project.initialize(self.root,proposal,apply=True)
        self.assertFalse((self.root/".engineering").exists())
        self.assertEqual((self.root/"README.md").read_text(),"existing")
        with project.edit_lock(self.root):
            pass
    def test_source_change_and_new_source(self):
        self.node()
        proposal=project.discover(self.root,["app"])
        self.write("app/compose.yaml","services: {}")
        with self.assertRaises(res.ContractError):
            project.initialize(self.root,proposal,apply=True)
        self.assertFalse((self.root/".engineering").exists())
    def test_drift_and_docs_sync(self):
        self.node()
        project.initialize(self.root,project.discover(self.root,["app"]),apply=True)
        self.assertTrue(project.drift(self.root)["clean"])
        self.write("app/package.json",'{"scripts":{}}')
        self.write("app/compose.yaml","services: {}")
        (self.root/"app/.node-version").unlink()
        self.write("README.md","# Human prose")
        changes=project.drift(self.root)["changes"]
        self.assertEqual({c["status"] for c in changes},{"changed","added","missing","generated_section_drift"})
        self.assertTrue(project.sync_docs(self.root,apply=True)["applied"])
        self.assertTrue((self.root/"README.md").read_text().startswith("# Human prose"))
        self.assertFalse(project.drift(self.root)["clean"])
    def test_legacy_migration_original_retained(self):
        original='{"checks":[{"name":"test","argv":["python","-m","pytest"],"quick":true}]}'
        self.write("engineering.json",original)
        proposal=project.discover(self.root)
        project.initialize(self.root,proposal,apply=True)
        self.assertEqual((self.root/"engineering.json").read_text(),original)
        self.assertEqual(project.load(self.root)["verification"]["checks"]["status"],"inferred")
    def test_paths_and_locks(self):
        for name in ("../escape","C:/path","a//b","/etc"):
            with self.assertRaises(res.ContractError):
                project.path_at(self.root,name)
        with project.edit_lock(self.root):
            with self.assertRaises(res.ContractError):
                with project.edit_lock(self.root):
                    self.fail("lock should block")
    def test_bad_discovery_inputs(self):
        self.write("package.json",'{"scripts":{},"scripts":{}}')
        with self.assertRaises(res.ContractError):
            project.discover(self.root)
        self.write("package.json",'{"scripts":[]}')
        with self.assertRaises(res.ContractError):
            project.discover(self.root)
        with self.assertRaises(res.ContractError):
            project.discover(self.root,["missing"])
    def test_cli_is_non_executing(self):
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                result=cli.main(["--project",str(self.root),*args])
            return result,out.getvalue()
        self.assertEqual(call("init")[0],0)
        self.assertEqual(call("init","--apply")[0],0)
        self.assertEqual(call("validate")[0],0)
        self.assertEqual(call("doctor")[0],1)
        code,result=call("verify","--plan","--full")
        self.assertEqual(code,1)
        self.assertFalse(json.loads(result)["authorized"])
        self.assertEqual(call("drift")[0],0)
        self.assertEqual(call("docs","sync")[0],0)
        self.assertEqual(call("compatibility")[0],0)
        with self.assertRaises(SystemExit):
            call("verify","--full")
    def test_plan_never_discovers(self):
        source=Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project"
        bundle=res.load_bundle(source)
        self.write("app/package-lock.json","{}")
        proposal={"bundle":bundle,"sources":{},"locations":[]}
        project.initialize(self.root,proposal,apply=True)
        with patch("aet.project.discover",side_effect=AssertionError("discovery not allowed")):
            result=cli.verify_plan(self.root,"quick")
        self.assertTrue(result["ready_for_planning"])
        self.assertFalse(result["authorized"])
        self.assertEqual([c["id"] for c in result["checks"]],["unit"])
        self.assertEqual(result["runtimes"][0]["install"]["cwd"],"app")
    def test_adapter_exact_versions_and_lockfiles(self):
        for kind in ("node","python"):
            family=adapters.MATRIX[kind]
            for manager,entry in family["managers"].items():
                for version in entry["versions"]:
                    name="yarn" if manager.startswith("yarn-") else manager
                    runtime={"id":"test","kind":kind,"version":family["runtime_versions"][0],"package_manager":{"name":name,"version":version,"lockfile":entry["lockfiles"][0]}}
                    plan=adapters.resolve(runtime)
                    self.assertEqual(plan["manager"],manager)
                    self.assertTrue(plan["requires_isolation"])
                    for bad in ("latest","999.0.0","^"+version):
                        invalid=copy.deepcopy(runtime)
                        invalid["package_manager"]["version"]=bad
                        with self.assertRaises(res.ContractError):
                            adapters.resolve(invalid)
                    invalid=copy.deepcopy(runtime)
                    invalid["package_manager"]["lockfile"]="unknown.lock"
                    with self.assertRaises(res.ContractError):
                        adapters.resolve(invalid)
    def test_atomic_conflict_preserves_file(self):
        self.write("README.md","new")
        with self.assertRaises(res.ContractError):
            project.atomic_write(self.root/"README.md",b"replacement",b"old")
        self.assertEqual((self.root/"README.md").read_text(),"new")

    def test_explicit_drift_acknowledgement(self):
        self.node()
        project.initialize(self.root,project.discover(self.root,["app"]),apply=True)
        self.write("app/package.json",'{"scripts":{}}')
        old=project.load(self.root)
        self.assertFalse(project.acknowledge_drift(self.root,"Reviewed source")["applied"])
        self.assertFalse(project.drift(self.root)["clean"])
        self.assertTrue(project.acknowledge_drift(self.root,"Reviewed source",apply=True)["applied"])
        self.assertTrue(project.drift(self.root)["clean"])
        self.assertEqual(project.load(self.root),old)
        with self.assertRaises(res.ContractError):
            project.acknowledge_drift(self.root," ")

    def test_typed_field_edit(self):
        project.initialize(self.root,project.discover(self.root),apply=True)
        value={"id":"demo","name":"Demo","description":"Example"}
        self.assertFalse(project.set_field(self.root,"project","identity",value,"confirmed","Maintainer",None)["applied"])
        self.assertEqual(project.load(self.root)["project"]["identity"]["status"],"unknown")
        self.assertTrue(project.set_field(self.root,"project","identity",value,"confirmed","Maintainer",None,apply=True)["applied"])
        self.assertEqual(project.load(self.root)["project"]["identity"]["value"],value)
        self.assertTrue(project.sync_docs(self.root)["changed"])
        with self.assertRaises(res.ContractError):
            project.set_field(self.root,"project","schema_version",1,"confirmed","Maintainer",None)
        with self.assertRaises(res.ContractError):
            project.set_field(self.root,"project","identity",None,"confirmed","Maintainer",None)

    def test_tracking_new_location(self):
        project.initialize(self.root,project.discover(self.root),apply=True)
        self.node()
        self.assertTrue(project.drift(self.root)["clean"])
        project.acknowledge_drift(self.root,"Reviewed new application",apply=True,locations=["app"])
        self.write("app/package.json",'{"scripts":{}}')
        self.assertFalse(project.drift(self.root)["clean"])

    def test_plan_blocked_on_unsupported_runtime_or_source_drift(self):
        source=Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project"
        bundle=res.load_bundle(source)
        self.write("app/package-lock.json","{}")
        proposal={"bundle":bundle,"sources":{},"locations":[]}
        project.initialize(self.root,proposal,apply=True)
        project.set_field(self.root,"environment","runtimes",[{**bundle["environment"]["runtimes"]["value"][0],"version":"999.0.0"}],"confirmed","test",None,apply=True)
        result=cli.verify_plan(self.root,"full")
        self.assertFalse(result["ready_for_planning"])
        self.assertTrue(any("not in compatibility" in b for b in result["blockers"]))

    def test_more_adapter_rejections_and_node_entrypoint(self):
        runtime={"id":"x","kind":"node","version":"22.14.0","package_manager":None}
        with self.assertRaisesRegex(res.ContractError,"must be declared"):
            adapters.resolve(runtime)
        runtime["kind"]="other"
        with self.assertRaisesRegex(res.ContractError,"Unsupported runtime"):
            adapters.resolve(runtime)
        runtime["kind"]="node";runtime["version"]="22"
        with self.assertRaisesRegex(res.ContractError,"non-exact"):
            adapters.resolve(runtime)
        with self.assertRaisesRegex(res.ContractError,"Unknown Node manager"):
            adapters.node_invocation("unknown","node",self.root,[])
        with self.assertRaisesRegex(res.ContractError,"not found"):
            adapters.node_invocation("npm","node",self.root,[])
        self.write("npm/bin/npm-cli.js","// test fixture")
        self.assertEqual(adapters.node_invocation("npm","node",self.root,["run","good"]),
                         ["node",str(self.root/"npm/bin/npm-cli.js"),"run","good"])
    def test_invalid_root_read_and_baseline(self):
        with self.assertRaises(OSError):
            project.root_path(self.root/"missing")
        self.write("file","x")
        with self.assertRaises(res.ContractError):
            project.root_path(self.root/"file")
        with self.assertRaises(res.ContractError):
            project.read_bytes(self.root,"missing")
        with self.assertRaises(res.ContractError):
            project.read_bytes(self.root,"file",0)
        with self.assertRaises(res.ContractError):
            project.discover(self.root,["."]*33)
        self.write("package.json","[]")
        with self.assertRaises(res.ContractError):
            project.discover(self.root)
        self.write("package.json","{}")
        project.initialize(self.root,project.discover(self.root),apply=True)
        baseline=self.root/".engineering/discovery.json"
        for bad in ("[]",'{"locations":[],"sources":{"../escape":"bad"}}','{"locations":[1],"sources":{}}'):
            baseline.write_text(bad,encoding="utf-8")
            with self.assertRaises(res.ContractError):
                project.drift(self.root)
        baseline.unlink()
        self.assertEqual(project.drift(self.root)["changes"][0]["status"],"baseline_missing")
        with self.assertRaises(res.ContractError):
            project.acknowledge_drift(self.root,"Reviewed")
    def test_python_and_service_discovery_hints(self):
        self.write("pyproject.toml","[project]")
        self.write("uv.lock","version=1")
        self.write("compose.yaml","services: {}")
        result=project.discover(self.root)
        self.assertEqual({h["kind"] for h in result["hints"]},{"python","service-config"})
        self.assertEqual(result["bundle"]["environment"]["runtimes"]["status"],"unknown")
        self.write("package.json",'{"packageManager":"npm@10.9.2"}')
        self.write(".nvmrc","22.14.0")
        self.write("package-lock.json","{}")
        self.write("yarn.lock","")
        self.assertEqual(project.discover(self.root)["bundle"]["environment"]["runtimes"]["status"],"unknown")
    def test_cli_write_modes_and_errors(self):
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                result=cli.main(["--project",str(self.root),*args])
            return result,out.getvalue()
        self.node()
        self.assertEqual(call("discover","--location","app")[0],0)
        self.assertEqual(call("onboard","--location","app","--apply")[0],0)
        self.assertEqual(call("set-field","project","maintainers","--status","confirmed","--source","Maintainer","--value-json",'["owner"]',"--apply")[0],0)
        self.assertEqual(call("docs","sync","--apply")[0],0)
        self.write("app/package.json","{}")
        self.assertEqual(call("drift")[0],1)
        self.assertEqual(call("drift","--apply")[0],2)
        self.assertEqual(call("drift","--acknowledge","Reviewed","--apply")[0],0)
        self.assertEqual(call("init","--apply")[0],2)
    def test_missing_cwd_and_lock_block_plan(self):
        source=Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project"
        bundle=res.load_bundle(source)
        proposal={"bundle":bundle,"sources":{},"locations":[]}
        project.initialize(self.root,proposal,apply=True)
        result=cli.verify_plan(self.root,"full")
        self.assertFalse(result["ready_for_planning"])
        self.assertTrue(any("working directory" in b for b in result["blockers"]))
        self.assertTrue(any("Missing regular file" in b for b in result["blockers"]))
    def test_atomic_destination_not_regular(self):
        target=self.root/"folder";target.mkdir()
        with self.assertRaises(res.ContractError):
            project.atomic_write(target,b"new")
