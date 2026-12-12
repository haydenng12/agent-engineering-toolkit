"""Optional agent answer producer tests; no live provider calls."""
import contextlib
import copy
import dataclasses
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aet import cli, exploration as ex, project, questionnaire
from aet import harness_contract as h, harness_payloads as hp, harness_registry as reg
from aet.harness import Role, Outcome
from contracts import res
from test_harness_v2 import ScriptedConnection
from aet.acp_adapter import ACPAdapter

class ExplorerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        (self.root/"README.md").write_bytes(b"# Original human text\n")
        (self.root/"AGENTS.md").write_bytes(b"Preserve my instructions\n")
        (self.root/"src").mkdir()
        self.code=self.root/"src"/"main.py"
        self.code.write_bytes(b'"""Example application."""\nprint("not executed")\n')
        project.initialize(self.root,project.discover(self.root),apply=True)
        self.bundle=project.load(self.root)

    def payload(self):
        return {"version":2,"role":"explorer","manifest_sha256":ex.identity(project.load(self.root)),
                "answers":[{"domain":"project","field":"identity","record":{
                    "status":"inferred","value":{"id":"demo","name":"Demo","description":"Example application"},
                    "source":"Proposed by agent","reason":"Purpose inferred from module docstring"}}],
                "evidence":[{"domain":"project","field":"identity","path":"src/main.py",
                    "sha256":"sha256:"+project.digest(self.code.read_bytes()),"start_line":1,"end_line":1}],
                "limitations":["Deployment not established"]}

    def test_plan_and_import_reuse_existing_records(self):
        plan=ex.plan(self.root)
        self.assertEqual(plan["manifest_sha256"],ex.identity(self.bundle))
        self.assertEqual(plan["result_schema"]["properties"]["role"]["const"],"explorer")
        self.assertFalse(plan["authorized"])
        self.assertIn(("project","identity"),{(q["domain"],q["field"]) for q in plan["questions"]})
        self.assertIn(("policy","sandbox"),{(q["domain"],q["field"]) for q in plan["operator_or_existing"]})
        original=(self.root/"README.md").read_bytes()
        with patch("aet.questionnaire.apply_answers",wraps=questionnaire.apply_answers) as apply:
            preview=ex.import_result(self.root,self.payload())
            self.assertEqual(apply.call_count,1)
        self.assertFalse(preview["applied"])
        self.assertEqual(project.load(self.root),self.bundle)
        self.assertEqual((self.root/"README.md").read_bytes(),original)
        with patch("aet.project.discover",side_effect=AssertionError("no repeated discovery")):
            result=ex.import_result(self.root,self.payload(),apply=True)
        self.assertTrue(result["applied"])
        self.assertFalse(result["authorized"])
        self.assertFalse(result["readiness"]["ready_for_planning"])
        actual=project.load(self.root)
        self.assertEqual(actual["project"]["identity"],result["answers"][0]["record"])
        self.assertEqual(actual["project"]["identity"]["status"],"inferred")
        self.assertIn("src/main.py#L1-L1@sha256:",actual["project"]["identity"]["source"])
        expected=copy.deepcopy(self.bundle)
        expected["project"]["identity"]=actual["project"]["identity"]
        self.assertEqual(actual,expected)
        self.assertFalse(project.sync_docs(self.root)["changed"])
        self.assertTrue((self.root/"README.md").read_bytes().startswith(b"# Original human text\n"))
        self.assertEqual((self.root/"AGENTS.md").read_bytes(),b"Preserve my instructions\n")
        self.assertEqual(self.code.read_bytes(),b'"""Example application."""\nprint("not executed")\n')
        self.assertNotIn("identity",{q["field"] for q in ex.plan(self.root)["questions"] if q["domain"]=="project"})

    def test_icm_exploration_import(self):
        from aet import icm
        m=icm.migration(self.root)
        icm.migration(self.root,apply=True,approved_digest=m["migration_sha256"])
        self.assertEqual(ex.plan(self.root)["reference_catalog"],".engineering/CONTEXT.md")
        self.assertEqual(ex.plan(self.root)["layout"],"icm")
        result=ex.import_result(self.root,self.payload(),apply=True)
        self.assertTrue(result["applied"])
        self.assertEqual(project.load(self.root)["project"]["identity"]["status"],"inferred")
        self.assertFalse(project.path_at(self.root,icm.LEGACY["project"]).exists())
        self.assertEqual((self.root/"AGENTS.md").read_bytes(),b"Preserve my instructions\n")

    def test_no_overwrite_or_stale_manifest(self):
        before=self.payload()
        project.set_field(self.root,"project","identity",before["answers"][0]["record"]["value"],
                          "confirmed","Maintainer",None,apply=True)
        with self.assertRaisesRegex(res.ContractError,"Manifest changed"):
            ex.import_result(self.root,before,apply=True)
        with self.assertRaisesRegex(res.ContractError,"cannot replace"):
            ex.import_result(self.root,self.payload(),apply=True)

    def test_evidence_staleness_line_bounds_and_race(self):
        payload=self.payload()
        self.code.write_bytes(b"changed\n")
        with self.assertRaisesRegex(res.ContractError,"Stale evidence"):
            ex.import_result(self.root,payload,apply=True)
        payload=self.payload();payload["evidence"][0]["end_line"]=2
        with self.assertRaisesRegex(res.ContractError,"line range"):
            ex.import_result(self.root,payload,apply=True)
        payload=self.payload()
        original=questionnaire.apply_answers
        def changed(root,answers,**kw):
            self.code.write_bytes(b"changed again\n")
            return original(root,answers,**kw)
        with patch("aet.questionnaire.apply_answers",side_effect=changed):
            with self.assertRaisesRegex(res.ContractError,"Stale evidence"):
                ex.import_result(self.root,payload,apply=True)
        self.assertEqual(project.load(self.root),self.bundle)

    def test_shape_rejections(self):
        invalid=[]
        for key,value in (("version",True),("role","implementer"),("manifest_sha256","wrong"),
                          ("answers",None),("evidence",None),("limitations",None),("limitations",[""])):
            p=self.payload();p[key]=value;invalid.append(p)
        for d,f in (("policy","sandbox"),("review","approval_mode"),("verification","protected_suite"),
                    ("environment","secrets"),("architecture","allowed_dependencies"),("project","schema_version")):
            p=self.payload();p["answers"][0].update(domain=d,field=f);invalid.append(p)
        for status in ("confirmed","unknown","not_applicable","stale"):
            p=self.payload();p["answers"][0]["record"]["status"]=status;invalid.append(p)
        for value in (None,[],{}):
            p=self.payload();p["answers"][0]["record"]["value"]=value;invalid.append(p)
        p=self.payload();p["answers"].append(p["answers"][0]);invalid.append(p)
        p=self.payload();p["answers"][0]["extra"]=1;invalid.append(p)
        p=self.payload();p["answers"][0]["record"]["extra"]=1;invalid.append(p)
        p=self.payload();p["evidence"]=[];invalid.append(p)
        p=self.payload();p["evidence"].append(p["evidence"][0]);invalid.append(p)
        for key,value in (("path","../outside"),("path",".env"),("path",".git/config"),("path",".engineering/project.yaml"),
                          ("path","node_modules/dep.js"),("path","key.pem"),("path","."),
                          ("sha256","invalid"),("start_line",True),("end_line",0),("field","requirements")):
            p=self.payload();p["evidence"][0][key]=value;invalid.append(p)
        p=self.payload();p["evidence"][0]["extra"]=True;invalid.append(p)
        for payload in invalid:
            with self.subTest(payload=repr(payload)[:150]),self.assertRaises(res.ContractError):
                ex.validate_shape(payload)
        self.assertEqual(project.load(self.root),self.bundle)

    def test_invalid_res_value_and_empty_proposal(self):
        payload=self.payload()
        payload["answers"][0]["record"]["value"]={"not":"valid identity"}
        with self.assertRaises(res.ContractError):
            ex.import_result(self.root,payload,apply=True)
        payload=self.payload()
        payload["answers"]=[];payload["evidence"]=[]
        self.assertFalse(ex.import_result(self.root,payload,apply=True)["applied"])
        self.assertEqual(project.load(self.root),self.bundle)

    def test_evidence_budgets_and_binary(self):
        for raw in (b"\xff",b"\0abc"):
            self.code.write_bytes(raw)
            with self.assertRaises(res.ContractError):
                ex.import_result(self.root,self.payload(),apply=True)
        self.code.write_bytes(b"valid\n")
        for name,value in (("MAX_FILES",0),("MAX_TOTAL",1),("MAX_FILE",1)):
            payload=self.payload()
            with patch.object(ex,name,value),self.assertRaises(res.ContractError):
                ex.import_result(self.root,payload)
        with patch.object(ex,"MAX_REFERENCES",0),self.assertRaises(res.ContractError):
            ex.validate_shape(self.payload())

    def test_cli_and_input_file_bounds(self):
        file=self.root/"proposal.json"
        file.write_text(json.dumps(self.payload()),encoding="utf-8")
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
                code=cli.main(["--project",str(self.root),"explore",*args])
            return code,out.getvalue()
        self.assertEqual(call("plan")[0],0)
        self.assertEqual(call("plan","--apply")[0],2)
        self.assertEqual(call("import")[0],2)
        self.assertFalse(json.loads(call("import","--result",str(file))[1])["applied"])
        self.assertTrue(json.loads(call("import","--result",str(file),"--apply")[1])["applied"])
        for raw in (b'{"x":1,"x":2}',b"x"*(1024*1024+1)):
            file.write_bytes(raw)
            self.assertEqual(call("import","--result",str(file))[0],2)

class ExplorerHarnessTests(unittest.IsolatedAsyncioTestCase):
    async def test_generic_acp_role_and_profile(self):
        digest="sha256:"+"a"*64
        req=h.Request("request","run",Role.EXPLORER,"explore","model-a",h.Mode.MANAGED,digest,digest,"workspace",
                      h.Context(ex.TASK,(("answers","RES answers"),)),h.Budget(30,100,0))
        payload={"version":2,"role":"explorer","manifest_sha256":digest,
                 "answers":[],"evidence":[],"limitations":["No information established"]}
        conn=ScriptedConnection(output=payload)
        adapter=ACPAdapter(conn,"/isolated/workspace")
        conn.adapter=adapter
        cap=adapter.capabilities()
        self.assertFalse(h.negotiate(req,cap,h.Controls(True,False,True,True,True),h.Auth.NONE).compatible)
        decision=h.negotiate(req,cap,h.Controls(True,True,True,True,True),h.Auth.NONE)
        self.assertTrue(decision.compatible)
        self.assertFalse(decision.authorized)
        session=await adapter.start(req)
        result=await adapter.prompt(session)
        self.assertEqual(result.payload,payload)
        await adapter.close(session)
        self.assertEqual(hp.validate_payload(req,payload),payload)
        with self.assertRaises(res.ContractError):
            hp.validate_payload(dataclasses.replace(req,role=Role.IMPLEMENTER),payload)
        profiles=reg.parse_profiles(json.dumps({"version":1,"profiles":{"explore":{
            "adapter":"acp","models":["model-a"],"auth":"none","credential_ref":None,"roles":["explorer"],"mode":"managed"}}}).encode())
        self.assertEqual(reg.Registry(profiles).select("explore",Role.EXPLORER,"model-a",h.Mode.MANAGED).name,"explore")
        with self.assertRaises(res.ContractError):
            reg.Registry(profiles).select("explore",Role.IMPLEMENTER,"model-a",h.Mode.MANAGED)
