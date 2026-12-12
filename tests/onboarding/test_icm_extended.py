import asyncio
import contextlib
import copy
import dataclasses
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock,patch
from aet import context_workspace as cw,icm_upstream as upstream,workflow,context_report,dependency_analysis as da,context_map,project,cli,harness_contract as h
from aet.acp_adapter import ACPAdapter
from aet.harness import Role
from contracts import res
import test_icm as fixture_module

class ExtendedICM(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture_module.ICMTests("test_primary_and_existing_operations")
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.fixture.init()
        self.root=self.fixture.root;self.parent=self.fixture.parent;self.task=self.fixture.task_path
        self.bundle=self.fixture.bundle
    def test_upstream_and_walk(self):
        identity,data=upstream.distribution()
        self.assertEqual(identity["commit"],upstream.COMMIT)
        self.assertEqual(set(data),upstream.INVENTORY)
        self.assertIn(b"MIT License",data["LICENSE"])
        destination=self.parent/"icm-architect"
        self.assertEqual(upstream.export(self.root,destination,identity["content_sha256"])["directory"],str(destination))
        self.assertEqual((destination/"SKILL.md").read_bytes(),data["SKILL.md"])
        with self.assertRaises(res.ContractError):upstream.export(self.root,self.parent/"wrong",identity["content_sha256"])
        with self.assertRaises(res.ContractError):upstream.export(self.root,destination,"bad")
        plan=cw.plan(self.root,"explorer",self.task,template="exploration",stage_id="01_explore")
        output=self.parent/"view"
        cw.prepare(self.root,"explorer",self.task,[],32768,output,plan["context_sha256"],template="exploration",stage_id="01_explore")
        report=cw.walk(output,plan["context_sha256"])
        self.assertEqual(report["route"],["AGENTS.md","CONTEXT.md","01_explore/CONTEXT.md"])
        self.assertTrue(report["links_valid"])
        self.assertIn(["01_explore/CONTEXT.md","_shared/project.md"],report["edges"])
        self.assertEqual(report["status"],"prepared; no verified execution")
        html=context_report.render(dict(report,role="<script>alert(1)</script>"))
        self.assertIn(b"&lt;script&gt;",html);self.assertNotIn(b"<script>",html)
        dest=self.parent/"report.html"
        self.assertEqual(context_report.write(self.root,output,plan["context_sha256"],dest)["report"],str(dest))
        with self.assertRaises(res.ContractError):context_report.write(self.root,output,plan["context_sha256"],output/"report.html")
        with self.assertRaises(FileExistsError):context_report.write(self.root,output,plan["context_sha256"],dest)
        lock,content,_=cw.capture(output,plan["context_sha256"])
        with self.assertRaises(res.ContractError):upstream.walk(dict(lock,upstream={}),content)
        for altered in (dict(content,**{"AGENTS.md":b"# no route\n"}),dict(content,**{"CONTEXT.md":b"[missing](missing.md)"})):
            with self.assertRaises(res.ContractError):upstream.walk(lock,altered)
        with patch("aet.icm_upstream.subprocess.run",side_effect=subprocess.TimeoutExpired("links",10)):
            with self.assertRaises(res.ContractError):upstream.walk(lock,content)
        with self.assertRaises(res.ContractError):upstream.stage_contract(dict(data,**{"assets/templates/stage-CONTEXT.md":b"# Broken"}),"stage",[],["job"],"out","check")
    def test_distribution_tamper(self):
        from tempfile import TemporaryDirectory
        identity,data=upstream.distribution()
        import shutil
        with TemporaryDirectory() as tmp:
            path=Path(tmp)
            for name,raw in data.items():
                target=path/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
            manifest=upstream.ROOT.joinpath("UPSTREAM.json").read_bytes()
            (path/"UPSTREAM.json").write_bytes(manifest)
            with patch("aet.icm_upstream.ROOT",path):
                self.assertEqual(upstream.distribution()[0],identity)
                (path/"SKILL.md").write_bytes(b"tampered")
                with self.assertRaises(res.ContractError):upstream.distribution()
                (path/"SKILL.md").write_bytes(data["SKILL.md"])
                (path/"UPSTREAM.json").write_bytes(b"{}")
                with self.assertRaises(res.ContractError):upstream.distribution()
                (path/"UPSTREAM.json").unlink()
                with self.assertRaises(res.ContractError):upstream.distribution()
    def test_workflow_guardrails(self):
        for name in workflow.NAMES:self.assertEqual(workflow.load(self.root,name)["version"],1)
        v=workflow.load(self.root,"bugfix")
        for bad in ({},dict(v,version=True),dict(v,stages=[]),dict(v,stages=v["stages"][:2]),
                    dict(v,stages=[dict(v["stages"][0],id="01_bad/path")]),
                    dict(v,stages=[dict(v["stages"][0],requires=["01_explore"])]),
                    dict(v,references=[{}]),dict(v,references=[{"path":"notes.md","roles":["verifier"],"components":[]}]),
                    dict(v,references=[{"path":"notes.md","roles":["explorer"],"components":[],"required":1}])):
            with self.assertRaises(res.ContractError):workflow.validate(bad)
        with self.assertRaises(res.ContractError):workflow.load(self.root,"unknown")
        with self.assertRaises(res.ContractError):workflow.load(self.root,"bugfix",self.task)
        for role,stage in (("reviewer","01_explore"),("verifier","03_verify"),("explorer","unknown")):
            with self.assertRaises(res.ContractError):workflow.select(self.bundle,v,stage,role,[])
        with self.assertRaises(res.ContractError):cw.plan(self.root,"implementer",self.task,template="bugfix",stage_id="02_implement")
        with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task,stage_id="01_explore")
        with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task,delivery="other")
    def test_stage_artifacts_selection_and_freshness(self):
        v=workflow.load(self.root,"bugfix")
        (self.root/"db.md").write_text("# Database notes")
        (self.root/"web.md").write_text("# Web notes")
        v["references"]=[{"path":"db.md","roles":["implementer"],"components":["db"],"required":False},
                         {"path":"web.md","roles":["implementer"],"components":["web"]}]
        path=self.parent/"workflow.json";path.write_bytes(project.json_bytes(v))
        store=self.parent/"artifacts";store.mkdir()
        data=b'{"role":"explorer","observations":[]}\n'
        identity="sha256:"+project.digest(data)
        (store/("sha256-"+identity[7:]+".txt")).write_bytes(data)
        self.fixture.write_task(dict(self.fixture.task,stage_inputs={"01_explore":identity}))
        opts=dict(workflow_path=path,stage_id="02_implement",changed=["db/migration.sql"],artifact_store=store,delivery="progressive")
        spec=cw.plan(self.root,"implementer",self.task,**opts)
        self.assertEqual(spec["artifacts"][0]["kinds"],["stage:01_explore"])
        self.assertEqual(len(spec["optional"]),1)
        self.assertEqual(spec["selection"]["potential_dependents"],["web"])
        output=self.parent/"view"
        cw.prepare(self.root,"implementer",self.task,[],32768,output,spec["context_sha256"],**opts)
        self.assertTrue(cw.freshness(self.root,output,spec["context_sha256"],"implementer",self.task,[],32768,**opts)["fresh"])
        (self.root/"db.md").write_text("# Revised notes")
        report=cw.freshness(self.root,output,spec["context_sha256"],"implementer",self.task,[],32768,**opts)
        self.assertFalse(report["fresh"]);self.assertIn(spec["optional"][0],report["changed_files"])
        with self.assertRaises(res.ContractError):cw.prepare(self.root,"implementer",self.task,[],32768,self.parent/"stale",spec["context_sha256"],**opts)
        # Unknown/unmapped paths conservatively retain all role-matched references.
        self.assertEqual(len(workflow.select(self.bundle,v,"02_implement","implementer",["unknown"])[1]),2)
        self.assertEqual(workflow.select(self.bundle,v,"02_implement","implementer",["app/main.py"])[1],["web.md"])
        invalid=copy.deepcopy(v);invalid["references"][0]["components"]=["unknown"]
        with self.assertRaises(res.ContractError):workflow.select(self.bundle,invalid,"02_implement","implementer",[])
    def test_progressive_delivery_boundaries(self):
        from test_harness_v2 import request,capability,controls
        definition=workflow.load(self.root,"bugfix")
        definition["references"]=[{"path":"notes.md","roles":["implementer"],"components":[],"required":False}]
        wf=self.parent/"workflow.json";wf.write_bytes(project.json_bytes(definition))
        store=self.parent/"artifacts";store.mkdir()
        raw=b'{"role":"explorer","synthetic":true}'
        identity="sha256:"+project.digest(raw)
        (store/("sha256-"+identity[7:]+".txt")).write_bytes(raw)
        self.fixture.write_task(dict(self.fixture.task,stage_inputs={"01_explore":identity}))
        options=dict(workflow_path=wf,stage_id="02_implement",artifact_store=store,delivery="progressive")
        spec=cw.plan(self.root,"implementer",self.task,**options)
        output=self.parent/"view"
        cw.prepare(self.root,"implementer",self.task,[],32768,output,spec["context_sha256"],**options)
        req=request(snapshot=self.fixture.d,policy=self.fixture.d,context=cw.harness_context(output,spec["context_sha256"]),context_sha256=spec["context_sha256"],context_delivery="progressive")
        self.assertFalse(h.negotiate(req,dataclasses.replace(capability(),context_package=True),controls(),h.Auth.NONE).compatible)
        for altered in (dataclasses.replace(req,context_delivery="bad"),dataclasses.replace(req,context_sha256=None)):
            with self.assertRaises(res.ContractError):h.validate_request(altered)
        with self.assertRaises(res.ContractError):cw.resolve_request(output,dataclasses.replace(req,context_delivery="eager"))
        class Peer:
            def __init__(self,mode):self.mode=mode
            async def request(self,method,params):
                if method=="initialize":return {"protocolVersion":1}
                if method=="session/new":return {"sessionId":"sid","configOptions":[{"id":"model","category":"model","type":"select","currentValue":req.model}]}
                data=json.loads(params["prompt"][0]["text"])
                initial={f["path"] for f in data["context_files"]}
                assert "_shared/policy.md" not in initial
                for invalid in ({"sessionId":"other","path":"_shared/policy.md"},{"sessionId":"sid","path":"../outside"}):
                    with self.outer.assertRaises(res.ContractError):self.adapter.read_context(invalid)
                if self.mode in ("all","optional"):
                    for entry in data["context_catalog"]:
                        if entry["path"] in initial or (not entry["required"] and self.mode=="all"):continue
                        retrieved=self.adapter.read_context({"sessionId":"sid","path":entry["path"]})
                        assert retrieved["sha256"]==entry["sha256"]
                    with self.outer.assertRaises(res.ContractError):self.adapter.read_context({"sessionId":"sid","path":"_shared/policy.md"})
                elif self.mode=="flood":
                    for _ in range(30):
                        with self.outer.assertRaises(res.ContractError):self.adapter.read_context({"sessionId":"sid","path":"outside"})
                self.adapter.update({"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":json.dumps({"version":2,"role":"implementer","summary":"fixture","changed_paths":[],"limitations":[]})}}})
                return {"stopReason":"end_turn"}
            async def close(self):pass
        async def run():
            for mode in ("all","optional","skip","flood"):
                peer=Peer(mode);peer.outer=self
                adapter=ACPAdapter(peer,"/workspace",context_package=output);peer.adapter=adapter
                self.assertTrue(adapter.capabilities().progressive_context)
                with self.assertRaises(res.ContractError):adapter.read_context({})
                session=await adapter.start(req)
                if mode in ("all","optional"):
                    await adapter.prompt(session)
                    self.assertEqual(bool(set(spec["optional"]).intersection(adapter._context_reads)),mode=="optional")
                else:
                    with self.assertRaises(res.ContractError):await adapter.prompt(session)
                await adapter.close()
        asyncio.run(run())
    def test_dependency_analysis_and_map(self):
        db=self.root/"db";web=self.root/"web";db.mkdir();web.mkdir()
        (db/"__init__.py").write_text("from . import data\n")
        (db/"data.py").write_text("VALUE=42\n")
        (web/"main.py").write_text("from db import data\nimport unknown\nimport importlib\nimportlib.import_module(name)\n")
        (web/"invalid.py").write_text("from")
        paths=["db/__init__.py","db/data.py","web/main.py","web/invalid.py"]
        result=da.analyze(self.root,paths)
        self.assertIn({"from":"db/__init__.py","to":"db/data.py","specifier":".","line":1,"kind":"from"},result["edges"])
        self.assertIn("web/main.py",result["incomplete"])
        self.assertIn("web/invalid.py",result["incomplete"])
        self.assertTrue(result["unresolved"])
        self.assertEqual(da.validate(self.root,result),result)
        with self.assertRaises(res.ContractError):da.validate(self.root,dict(result,analysis_sha256="bad"))
        (db/"data.py").write_text("VALUE=43")
        with self.assertRaises(res.ContractError):da.validate(self.root,result)
        (db/"data.py").write_text("VALUE=42\n")
        report=context_map.impact(self.bundle,["db/data.py"],analysis=result)
        self.assertIn("web/main.py",report["observed_dependents"])
        self.assertEqual(report["mandatory_checks"]["full"],["integration","unit"])
        self.assertEqual(da.resolve("web/a.ts",{"specifier":"./b.js"}, {"web/a.ts","web/b.ts"}, {},["."]),["web/b.ts"])
        self.assertEqual(da.resolve("web/a.ts",{"specifier":"../../outside"},set(),{},["."]),[])
        self.assertEqual(da.resolve("web/a.ts",{"specifier":"alias"},set(),{},["."]),[])
        for bad in ([],["db/data.py"]*2,["notes.md"]):
            with self.assertRaises(res.ContractError):da.analyze(self.root,bad)
        for value in ([],["../outside"]):
            with self.assertRaises(res.ContractError):da.analyze(self.root,paths,python_roots=value)
        (web/"binary.py").write_bytes(b"\0")
        with self.assertRaises(res.ContractError):da.analyze(self.root,["web/binary.py"])
        (web/"invalid.py").write_bytes(b"\xff")
        with self.assertRaises(res.ContractError):da.analyze(self.root,["web/invalid.py"])
        (web/"a.ts").write_text("export const x=1")
        with self.assertRaises(res.ContractError):da.analyze(self.root,["web/a.ts"])
        archive=self.parent/"bad.tgz";archive.write_bytes(b"bad")
        with self.assertRaises(res.ContractError):da.analyze(self.root,["web/a.ts"],typescript_archive=archive)
        with patch("aet.dependency_analysis.typescript_imports",return_value={"web/a.ts":{"imports":[{"specifier":"./b","line":1,"kind":"static"}],"dynamic":False,"error":False}}):
            ts=da.analyze(self.root,["web/a.ts"],typescript_archive=archive)
            self.assertEqual(ts["typescript_version"],da.TS_VERSION)
            self.assertEqual(len(ts["unresolved"]),1)
    def test_cli_workflow_and_graph(self):
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
                code=cli.main(["--project",str(self.root),*args])
            return code,json.loads(out.getvalue()) if out.getvalue() else None
        self.assertEqual(call("icm","upstream")[1]["commit"],upstream.COMMIT)
        self.assertEqual(call("icm","workflow","--template","bugfix")[1]["stages"][2]["controller_owned"],True)
        self.assertEqual(call("icm","upstream","--apply")[0],2)
        self.assertEqual(call("icm","analyze")[0],2)
        self.assertEqual(call("context","plan")[0],2)
        args=["--role","explorer","--task",str(self.task),"--template","exploration","--stage","01_explore"]
        code,spec=call("context","plan",*args);self.assertEqual(code,0)
        output=self.parent/"view";approved=["--output",str(output),"--approve-digest",spec["context_sha256"]]
        self.assertEqual(call("context","prepare",*args,*approved)[0],0)
        self.assertEqual(call("context","check",*args,*approved)[1]["fresh"],True)
        self.assertEqual(call("context","walk",*approved)[1]["links_valid"],True)
        self.assertEqual(call("context","visualize",*approved,"--report",str(self.parent/"graph.html"))[0],0)
        self.assertEqual(call("context","visualize",*approved)[0],2)
        self.assertEqual(call("context","walk")[0],2)

    def test_pipeline_handoffs(self):
        store=self.parent/"artifacts";store.mkdir()
        ids={}
        for stage,raw in (("01_explore",b'{"role":"explorer","synthetic":true}'),("02_implement",b'{"role":"implementer","synthetic":true}'),("03_verify",b'{"synthetic":true,"not_independent_evidence":true}')):
            digest="sha256:"+project.digest(raw)
            ids[stage]=digest
            (store/("sha256-"+digest[7:]+".txt")).write_bytes(raw)
        for template in ("bugfix","feature","audit","exploration"):
            definition=workflow.load(self.root,template)
            for stage in definition["stages"]:
                if stage["role"]=="verifier":continue
                task=dict(self.fixture.task,stage_inputs={s:ids[s] for s in stage["requires"]})
                task["evidence"]=[ids[s] for s in stage["requires"] if s=="03_verify"]
                self.fixture.write_task(task)
                opts=dict(template=template,stage_id=stage["id"],artifact_store=store)
                spec=cw.plan(self.root,stage["role"],self.task,**opts)
                output=self.parent/(template+"-"+stage["id"])
                cw.prepare(self.root,stage["role"],self.task,[],32768,output,spec["context_sha256"],**opts)
                report=cw.walk(output,spec["context_sha256"])
                self.assertEqual(report["output"],workflow.OUTPUTS[stage["role"]])
                self.assertEqual(len(report["artifacts"]),len(stage["requires"]))
                self.assertFalse(report["authorized"])
                if task["evidence"]:
                    self.fixture.write_task(dict(task,evidence=[]))
                    with self.assertRaises(res.ContractError):cw.plan(self.root,stage["role"],self.task,**opts)

    def test_artifact_store(self):
        from aet import artifacts
        from filelock import FileLock
        store=self.parent/"store";store.mkdir()
        source=self.parent/"source.txt";source.write_bytes(b"working artifact\n")
        plan=artifacts.plan(self.root,source);identity=plan["artifact_sha256"]
        self.assertEqual(plan["bytes"],17)
        self.assertFalse(artifacts.add(self.root,store,source,identity)["reused"])
        self.assertTrue(artifacts.add(self.root,store,source,identity)["reused"])
        self.assertEqual(artifacts.inspect(self.root,store,identity),plan)
        self.assertEqual(artifacts.read(store,identity),source.read_bytes())
        with FileLock(str(store/".aet-artifacts.lock"),timeout=0):
            with self.assertRaises(res.ContractError):artifacts.add(self.root,store,source,identity)
        for raw in (b"",b"\0",b"\xff",b"x"*(artifacts.MAX_BYTES+1)):
            source.write_bytes(raw)
            with self.assertRaises(res.ContractError):artifacts.plan(self.root,source)
        source.write_bytes(b"changed")
        with self.assertRaises(res.ContractError):artifacts.add(self.root,store,source,identity)
        source.write_bytes(b"working artifact\n")
        target=store/plan["filename"];target.write_bytes(b"corrupted")
        with self.assertRaises(res.ContractError):artifacts.inspect(self.root,store,identity)
        with self.assertRaises(res.ContractError):artifacts.add(self.root,store,source,identity)
        with self.assertRaises(res.ContractError):artifacts.plan(self.root,self.root/"notes.md")
        with self.assertRaises(res.ContractError):artifacts.file_bytes(store)
        target.unlink()
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
                code=cli.main(["--project",str(self.root),"artifact",*args])
            return code,json.loads(out.getvalue()) if out.getvalue() else None
        self.assertEqual(call("plan","--source",str(source))[1],plan)
        self.assertEqual(call("add","--source",str(source),"--store",str(store),"--approve-digest",identity,"--apply")[0],0)
        self.assertEqual(call("inspect","--store",str(store),"--approve-digest",identity)[1],plan)
        for op in ("plan","add","inspect"):self.assertEqual(call(op)[0],2)

    def test_invalid_locked_context_contracts(self):
        # Recompute a synthetic operator digest to exercise semantic validation
        # beyond ordinary tamper detection. Never treat these as valid approvals.
        spec=cw.plan(self.root,"explorer",self.task)
        workspace=self.parent/"view"
        cw.prepare(self.root,"explorer",self.task,[],32768,workspace,spec["context_sha256"])
        path=workspace/"context-lock.json"
        def rewrite(update):
            lock=copy.deepcopy(spec)
            update(lock)
            lock.pop("context_sha256",None)
            lock["context_sha256"]=cw.digest(lock)
            path.write_bytes(project.json_bytes(lock))
            return lock["context_sha256"]
        mutations=[
            lambda x:x.update(role="unknown"),
            lambda x:x.update(stage="02_wrong"),
            lambda x:x.update(compiler_sha256=self.fixture.d),
            lambda x:x.update(upstream={}),
            lambda x:x.update(files=[]),
            lambda x:x["references"].append({}),
            lambda x:x["references"][0].update(source=None),
            lambda x:x["references"][0].update(source="notes.md"),
            lambda x:x["references"][0].update(path="_shared/unknown.md"),
            lambda x:x.update(optional=["_shared/project.md"]),
            lambda x:x.update(artifacts=[{}]),
            lambda x:x["files"][0].update(path="outside"),
            lambda x:x["files"][0].update(bytes=0),
            lambda x:x.update(bytes=1),
        ]
        for mutate in mutations:
            with self.subTest(mutation=mutations.index(mutate)):
                with self.assertRaises(res.ContractError):cw.validate(workspace,rewrite(mutate))
        path.write_bytes(project.json_bytes(spec))
        with patch("aet.context_workspace.icm_upstream.walk",side_effect=res.ContractError("fixture failure")):
            target=self.parent/"failed"
            with self.assertRaises(res.ContractError):cw.prepare(self.root,"explorer",self.task,[],32768,target,spec["context_sha256"])
            self.assertFalse(target.exists())
        for field,value in (("stage_inputs",[]),("stage_inputs",{"01_explore":"bad"})):
            self.fixture.write_task(dict(self.fixture.task,**{field:value}))
            with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task)
        self.fixture.write_task(self.fixture.task)
        with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task,analysis={})

    def test_cold_walk_denies_missing_and_wrong_inputs(self):
        plan=cw.plan(self.root,"explorer",self.task)
        output=self.parent/"view"
        cw.prepare(self.root,"explorer",self.task,[],32768,output,plan["context_sha256"])
        lock,content,_=cw.capture(output,plan["context_sha256"])
        key=lock["stage"]+"/CONTEXT.md"
        raw=content[key]
        for altered in (raw.replace(b"## Inputs",b"## Missing"),
                        raw.replace(b"task.json",b"../outside.txt"),
                        raw.replace(b"Working (this run)",b"Unexpected"),
                        raw.replace(b"findings.json",b"wrong.json"),
                        raw.replace(b"[reference](../_shared/project.md)",b"[reference](../_shared/architecture.md)")):
            with self.assertRaises(res.ContractError):upstream.validate_routes(lock,dict(content,**{key:altered}))
        with patch("aet.icm_upstream.subprocess.run",return_value=Mock(returncode=1,stdout=b"failure")):
            with self.assertRaises(res.ContractError):upstream.walk(lock,content)
