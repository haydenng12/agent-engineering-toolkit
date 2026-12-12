import asyncio
import contextlib
import dataclasses
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from aet import icm,context_workspace as cw,project,transactions,questionnaire,cli,harness_contract as h
from aet.harness import Role
from aet.acp_adapter import ACPAdapter
from contracts import res

class ICMTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.parent=Path(tmp.name).resolve();self.root=self.parent/"project";self.root.mkdir()
        (self.root/"AGENTS.md").write_bytes(b"user-owned instructions\n")
        (self.root/"README.md").write_bytes(b"# Original prose\n")
        (self.root/"notes.md").write_bytes(b"explicit reference\n")
        self.bundle=res.load_bundle(Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project")
        self.proposal={"bundle":self.bundle,"locations":[],"sources":{}}
        self.d="sha256:"+"a"*64
        self.task={"task":"Fix fixture","criteria":[["AC1","Works"]],"snapshot":self.d,"policy":self.d,"evidence":[],"prior_findings":[]}
        self.task_path=self.parent/"task.json";self.write_task(self.task)
    def write_task(self,value):
        self.task_path.write_bytes(project.json_bytes(value))
    def init(self,layout="icm"):
        return project.initialize(self.root,self.proposal,layout=layout,apply=True)
    def test_primary_and_existing_operations(self):
        self.assertEqual(project.layout(self.root),"res")
        self.init()
        self.assertEqual(project.layout(self.root),"icm")
        self.assertEqual(project.load(self.root),self.bundle)
        self.assertFalse(project.drift(self.root)["changes"])
        self.assertFalse((self.root/".engineering/project.yaml").exists())
        self.assertEqual((self.root/"AGENTS.md").read_bytes(),b"user-owned instructions\n")
        self.assertIn(b".engineering/CONTEXT.md",(self.root/"README.md").read_bytes())
        p=self.root/icm.DOMAINS["project"]
        original=p.read_bytes()+b"\n## Local notes\nKeep this prose.\n";p.write_bytes(original)
        project.set_field(self.root,"project","maintainers",["owner"],"confirmed","operator",None,apply=True)
        self.assertTrue(p.read_bytes().endswith(b"Keep this prose.\n"))
        self.assertEqual(project.load(self.root)["project"]["maintainers"]["value"],["owner"])
        record={"status":"confirmed","value":["other"],"source":"operator","reason":None}
        self.assertTrue(questionnaire.apply_answers(self.root,[{"domain":"project","field":"maintainers","record":record}],apply=True)["applied"])
        self.assertEqual(project.load(self.root)["project"]["maintainers"],record)
        self.assertFalse(project.sync_docs(self.root,apply=True)["changed"])
        self.assertFalse(project.acknowledge_drift(self.root,"reviewed",apply=True)["authorized"])
    def test_migration_roundtrip_and_recovery(self):
        self.init("res")
        original={d:(self.root/icm.LEGACY[d]).read_bytes() for d in res.DOMAINS}
        m=icm.migration(self.root);self.assertFalse(m["applied"])
        with self.assertRaises(res.ContractError):icm.migration(self.root,apply=True,approved_digest=self.d)
        # Inject an interruption after the first legacy deletion.
        old=transactions.fsync_dir
        def fail(path):
            if not (self.root/icm.LEGACY["project"]).exists():raise KeyboardInterrupt
            old(path)
        with patch("aet.transactions.fsync_dir",side_effect=fail):
            with self.assertRaises(KeyboardInterrupt):icm.migration(self.root,apply=True,approved_digest=m["migration_sha256"])
        self.assertTrue(transactions.pending(self.root))
        with self.assertRaises(res.ContractError):project.load(self.root)
        transactions.recover(self.root,apply=True)
        self.assertEqual(project.load(self.root),self.bundle)
        self.assertFalse(icm.active(self.root))
        self.assertTrue(icm.migration(self.root,apply=True,approved_digest=m["migration_sha256"])["applied"])
        self.assertEqual(project.load(self.root),self.bundle)
        for d in res.DOMAINS:
            self.assertEqual((self.root/icm.ARCHIVE[d]).read_bytes(),original[d])
            self.assertFalse((self.root/icm.LEGACY[d]).exists())
        with self.assertRaises(res.ContractError):icm.migration(self.root)
        (self.root/icm.LEGACY["project"]).write_bytes(original["project"])
        with self.assertRaises(res.ContractError):project.load(self.root)
        (self.root/icm.LEGACY["project"]).unlink()
        (self.root/icm.MARKER).unlink()
        with self.assertRaises((res.ContractError,OSError)):project.load(self.root)
    def test_document_validation(self):
        self.init()
        p=self.root/icm.DOMAINS["project"];original=p.read_bytes()
        for raw in (b"not a block",original+original,original.replace(b"json",b"yaml",1),b"\xff",original.replace(b'"schema_version": 1',b'"schema_version": 99')):
            p.write_bytes(raw)
            with self.assertRaises(res.ContractError):project.load(self.root)
        p.write_bytes(original)
        (self.root/icm.CATALOG).write_bytes(b"changed")
        with self.assertRaises(res.ContractError):project.load(self.root)
        (self.root/icm.CATALOG).write_bytes(icm.CATALOG_TEXT)
        (self.root/icm.MARKER).write_bytes(b'{"version":2}')
        with self.assertRaises(res.ContractError):project.load(self.root)
        with self.assertRaises(res.ContractError):icm.render("unknown",{})
        with self.assertRaises(res.ContractError):icm.split(b"x"*(project.MAX_READ+1))
        with self.assertRaises(res.ContractError):transactions.validate_archives({icm.LEGACY["project"]:(b"x",None)})
    def test_scope_capture_and_tampering(self):
        self.init()
        for role in ("explorer","implementer","reviewer"):
            plan=cw.plan(self.root,role,self.task_path,["notes.md"])
            self.assertEqual(plan,cw.plan(self.root,role,self.task_path,["notes.md"]))
            domains={f["source"] for f in plan["references"]}
            self.assertIn(icm.DOMAINS["project"],domains)
            if role=="explorer":self.assertNotIn(icm.DOMAINS["policy"],domains)
            if role=="reviewer":self.assertNotIn(icm.DOMAINS["environment"],domains)
            output=self.parent/role
            cw.prepare(self.root,role,self.task_path,["notes.md"],32768,output,plan["context_sha256"])
            self.assertEqual(cw.validate(output,plan["context_sha256"]),plan)
            ctx=cw.harness_context(output,plan["context_sha256"])
            req=h.Request("id","run",Role(role),"fixture","model",h.Mode.MANAGED,self.d,self.d,"workspace",ctx,h.Budget(20,100,0),plan["context_sha256"])
            self.assertEqual(len(cw.resolve_request(output,req)),len(plan["files"]))
            for bad in (dataclasses.replace(req,snapshot="sha256:"+"b"*64),dataclasses.replace(req,context=h.Context("changed",ctx.criteria)),dataclasses.replace(req,role=Role.REVIEWER if role!="reviewer" else Role.EXPLORER)):
                with self.assertRaises(res.ContractError):cw.resolve_request(output,bad)
            with self.assertRaises(FileExistsError):cw.prepare(self.root,role,self.task_path,["notes.md"],32768,output,plan["context_sha256"])
            rogue=output/"rogue.txt";rogue.write_text("unexpected")
            with self.assertRaises(res.ContractError):cw.validate(output,plan["context_sha256"])
            rogue.unlink()
            (output/"_shared/project.md").write_bytes(b"tampered")
            with self.assertRaises(res.ContractError):cw.validate(output,plan["context_sha256"])
    def test_context_approval_and_input_errors(self):
        self.init("res")
        plan=cw.plan(self.root,"explorer",self.task_path)
        self.assertEqual(plan["references"][0]["source"],icm.LEGACY["project"])
        with self.assertRaises(res.ContractError):cw.prepare(self.root,"explorer",self.task_path,[],32768,self.root/"new",plan["context_sha256"])
        with self.assertRaises(res.ContractError):cw.prepare(self.root,"explorer",self.task_path,[],32768,self.parent/"new",self.d)
        for role,refs,limit in (("unknown",[],32768),("explorer",["notes.md"]*17,32768),
                                ("explorer",["notes.md","notes.md"],32768),("explorer",[".env"],32768),("explorer",[],1),("explorer",[],1024)):
            with self.assertRaises(res.ContractError):cw.plan(self.root,role,self.task_path,refs,limit)
        (self.root/"binary").write_bytes(b"\0")
        (self.root/"invalid").write_bytes(b"\xff")
        for name in ("binary","invalid"):
            with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task_path,[name])
        for bad in ({},dict(self.task,criteria=[]),dict(self.task,criteria=[["a"]]),dict(self.task,criteria=[["a","x"],["a","y"]]),dict(self.task,evidence="bad"),dict(self.task,evidence=["bad"]),dict(self.task,snapshot="bad")):
            self.write_task(bad)
            with self.assertRaises(res.ContractError):cw.plan(self.root,"explorer",self.task_path)
        self.write_task(dict(self.task,task="changed"))
        self.assertNotEqual(plan["context_sha256"],cw.plan(self.root,"explorer",self.task_path)["context_sha256"])
    def test_cli_migration_and_context(self):
        self.init("res")
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as stdout,contextlib.redirect_stderr(io.StringIO()):
                code=cli.main(["--project",str(self.root),*args])
            return code,json.loads(stdout.getvalue()) if stdout.getvalue() else None
        code,m=call("icm","migrate")
        self.assertEqual(code,0)
        self.assertEqual(call("icm","migrate","--apply")[0],2)
        self.assertEqual(call("icm","migrate","--apply","--approve-digest",m["migration_sha256"])[0],0)
        args=["--role","explorer","--task",str(self.task_path)]
        code,plan=call("context","plan",*args)
        self.assertEqual(code,0)
        self.assertEqual(call("context","prepare",*args)[0],2)
        self.assertEqual(call("context","prepare",*args,"--output",str(self.parent/"view"),"--approve-digest",plan["context_sha256"])[0],0)
    def test_acp_bound_delivery(self):
        from test_harness_v2 import request,capability,controls
        self.init()
        plan=cw.plan(self.root,"implementer",self.task_path)
        output=self.parent/"context"
        cw.prepare(self.root,"implementer",self.task_path,[],32768,output,plan["context_sha256"])
        ctx=cw.harness_context(output,plan["context_sha256"])
        req=request(snapshot=self.d,policy=self.d,context=ctx,context_sha256=plan["context_sha256"])
        self.assertFalse(h.negotiate(req,capability(),controls(),h.Auth.NONE).compatible)
        with self.assertRaises(res.ContractError):h.validate_request(dataclasses.replace(req,context_sha256="bad"))
        async def run():
            from unittest.mock import AsyncMock
            from aet import acp_adapter
            class Peer:
                def __init__(self):self.adapter=None;self.prompt=None
                async def request(self,method,params):
                    if method=="initialize":return {"protocolVersion":1}
                    if method=="session/new":return {"sessionId":"sid","configOptions":[{"id":"model","category":"model","type":"select","currentValue":req.model}]}
                    self.prompt=json.loads(params["prompt"][0]["text"])
                    self.adapter.update({"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":json.dumps({"version":2,"role":"implementer","summary":"fixture","changed_paths":[],"limitations":[]})}}})
                    return {"stopReason":"end_turn"}
                async def close(self):pass
            peer=Peer()
            adapter=ACPAdapter(peer,"/workspace",context_package=output);peer.adapter=adapter
            self.assertTrue(adapter.capabilities().context_package)
            session=await adapter.start(req)
            await adapter.prompt(session)
            self.assertEqual(peer.prompt["context_sha256"],plan["context_sha256"])
            self.assertIn("AGENTS.md",{f["path"] for f in peer.prompt["context_files"]})
            await adapter.close()
            with self.assertRaises(res.ContractError):await ACPAdapter(Peer(),"/workspace").start(req)
            with self.assertRaises(res.ContractError):await ACPAdapter(Peer(),"/workspace",context_package=output).start(dataclasses.replace(req,context_sha256=None))
        asyncio.run(run())

    def test_resolved_working_artifacts(self):
        self.init()
        data=b"synthetic independent check output\n"
        identity="sha256:"+project.digest(data)
        self.write_task(dict(self.task,evidence=[identity],prior_findings=[identity]))
        with self.assertRaises(res.ContractError):cw.plan(self.root,"reviewer",self.task_path)
        store=self.parent/"artifacts";store.mkdir()
        artifact=store/("sha256-"+identity[7:]+".txt")
        artifact.write_bytes(b"wrong")
        with self.assertRaises(res.ContractError):cw.plan(self.root,"reviewer",self.task_path,artifact_store=store)
        artifact.write_bytes(data)
        plan=cw.plan(self.root,"reviewer",self.task_path,artifact_store=store)
        self.assertEqual(len(plan["artifacts"]),1)
        self.assertEqual(plan["artifacts"][0]["kinds"],["evidence","prior_findings"])
        workspace=self.parent/"review"
        cw.prepare(self.root,"reviewer",self.task_path,[],32768,workspace,plan["context_sha256"],artifact_store=store)
        self.assertEqual((workspace/plan["artifacts"][0]["path"]).read_bytes(),data)
        context=cw.harness_context(workspace,plan["context_sha256"])
        self.assertEqual(context.evidence,(identity,))
        self.assertIn((plan["artifacts"][0]["path"],identity),context.documents)
        self.write_task(dict(self.task,evidence=[identity,identity]))
        with self.assertRaises(res.ContractError):cw.plan(self.root,"reviewer",self.task_path,artifact_store=store)
        self.write_task(dict(self.task,evidence=["sha256:"+format(i,"064x") for i in range(17)]))
        with self.assertRaises(res.ContractError):cw.plan(self.root,"reviewer",self.task_path,artifact_store=store)

    def test_advisory_map(self):
        from aet import context_map
        report=context_map.impact(self.bundle,["db/migrate.sql","unmapped.txt"])
        self.assertEqual(report["direct"],["db"])
        self.assertEqual(report["potential_dependents"],["web"])
        self.assertEqual(report["unmapped"],["unmapped.txt"])
        self.assertEqual(report["mandatory_checks"]["full"],["integration","unit"])
        self.assertFalse(report["authorized"])
        self.assertEqual(context_map.impact(self.bundle,["."])["direct"],["db","web"])
        incomplete=project.empty_bundle()
        self.assertEqual(context_map.impact(incomplete,["x"])["dependency_status"],"unknown")
        for paths in ([],[None],["../bad"]):
            with self.assertRaises(res.ContractError):context_map.impact(self.bundle,paths)
        self.init()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["--project",str(self.root),"icm","map","--changed","db/migrate.sql"]),0)
        self.assertEqual(json.loads(out.getvalue())["direct"],["db"])
