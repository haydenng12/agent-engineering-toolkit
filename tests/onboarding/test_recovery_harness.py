import contextlib
import dataclasses
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from aet import project, transactions, questionnaire, harness, cli
from contracts import res


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()

    def init(self):
        project.initialize(self.root,project.discover(self.root),apply=True)

    def write(self,name,data):
        path=self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)

    def test_actual_crash_and_recover(self):
        self.write("README.md",b"Human text\n")
        script="""
import os,sys
from pathlib import Path
from aet import project
root=Path(sys.argv[1])
original=project.atomic_write
def crash(path,data,expected=None):
    original(path,data,expected)
    if path.name=="project.yaml":
        os._exit(17)
project.atomic_write=crash
project.initialize(root,project.discover(root),apply=True)
"""
        p=subprocess.run([sys.executable,"-c",script,str(self.root)],capture_output=True,timeout=30)
        self.assertEqual(p.returncode,17,p.stderr)
        self.assertTrue(transactions.pending(self.root))
        self.assertTrue((self.root/".engineering/project.yaml").exists())
        with self.assertRaisesRegex(res.ContractError,"Pending transaction"):
            project.load(self.root)
        with self.assertRaisesRegex(res.ContractError,"Pending transaction"):
            project.initialize(self.root,project.discover(self.root))
        self.assertTrue(transactions.recover(self.root)["pending"])
        self.assertTrue(transactions.recover(self.root,apply=True)["applied"])
        self.assertFalse((self.root/".engineering").exists())
        self.assertFalse(transactions.pending(self.root))
        self.assertEqual((self.root/"README.md").read_bytes(),b"Human text\n")
        self.init()

    def test_ordinary_failure_rolls_back(self):
        self.write("README.md",b"Before")
        original=project.atomic_write
        def fail(path,data,expected=None):
            if path.name=="README.md":
                raise OSError("simulated")
            return original(path,data,expected)
        with patch("aet.project.atomic_write",side_effect=fail):
            with self.assertRaises(OSError):
                self.init()
        self.assertFalse(transactions.pending(self.root))
        self.assertFalse((self.root/".engineering").exists())
        self.assertEqual((self.root/"README.md").read_bytes(),b"Before")

    def test_recovery_refuses_conflicting_changes(self):
        self.write("README.md",b"independent edit")
        record={"version":1,"created_directory":False,"files":{"README.md":[transactions.encode(b"old"),transactions.encode(b"new")]}}
        self.write(transactions.JOURNAL,project.json_bytes(record))
        with self.assertRaisesRegex(res.ContractError,"Recovery conflict"):
            transactions.recover(self.root,apply=True)
        self.assertEqual((self.root/"README.md").read_bytes(),b"independent edit")
        self.assertTrue(transactions.pending(self.root))
        self.write("README.md",b"new")
        self.assertTrue(transactions.recover(self.root,apply=True)["applied"])
        self.assertEqual((self.root/"README.md").read_bytes(),b"old")
        self.assertFalse(transactions.recover(self.root)["pending"])

    def test_invalid_journal(self):
        for value in ([],{},{"version":True,"created_directory":False,"files":{}},
                      {"version":1,"created_directory":False,"files":{"../x":[None,"YQ=="]}},
                      {"version":1,"created_directory":False,"files":{"README.md":[None]}},
                      {"version":1,"created_directory":False,"files":{"README.md":[None,None]}},
                      {"version":1,"created_directory":True,"files":{".engineering/project.yaml":["YQ==","Yg=="]}}):
            self.write(transactions.JOURNAL,project.json_bytes(value))
            with self.assertRaisesRegex(res.ContractError,"Invalid recovery journal"):
                transactions.recover(self.root)
        self.write(transactions.JOURNAL,project.json_bytes({"version":1,"created_directory":True,"files":{".engineering/project.yaml":[None,"YQ=="]}}))
        self.write(".engineering/untracked.txt",b"keep")
        with self.assertRaisesRegex(res.ContractError,"untracked"):
            transactions.recover(self.root)

    def test_transaction_preconditions(self):
        with project.edit_lock(self.root):
            for entries in ({},{"AGENTS.md":(None,b"bad")},{"README.md":(b"absent",b"new")},
                            {"README.md":(None,None)},{".engineering/project.yaml":(None,b"x"*(res.MAX_BYTES+1))}):
                with self.assertRaises(res.ContractError):
                    transactions.commit_locked(self.root,entries)
            self.write(transactions.JOURNAL,b"{}")
            with self.assertRaisesRegex(res.ContractError,"Pending"):
                transactions.commit_locked(self.root,{"README.md":(None,b"new")})

    def test_questionnaire_batch(self):
        self.init()
        before=project.load(self.root)
        answer={"domain":"project","field":"identity","record":{"status":"confirmed","value":{"id":"demo","name":"Demo","description":"Test"},"source":"Maintainer","reason":None}}
        self.assertGreater(len(questionnaire.questions(before)),0)
        preview=questionnaire.apply_answers(self.root,[answer])
        self.assertFalse(preview["applied"])
        self.assertEqual(project.load(self.root),before)
        result=questionnaire.apply_answers(self.root,[answer],apply=True)
        self.assertTrue(result["applied"])
        self.assertFalse(result["authorized"])
        self.assertFalse(project.sync_docs(self.root)["changed"])
        self.assertFalse(transactions.pending(self.root))
        for bad in (None,[answer,answer],[{}],[{**answer,"field":"unknown"}],[{**answer,"record":None}]):
            with self.assertRaises(res.ContractError):
                questionnaire.apply_answers(self.root,bad,apply=True)
        with patch("sys.stdin.isatty",return_value=False):
            self.assertTrue(questionnaire.configure(self.root)["questions"])
        answers=self.root/"answers.json"
        answers.write_text(json.dumps([answer]),encoding="utf-8")
        self.assertFalse(questionnaire.configure(self.root,answers,apply=True)["applied"])
        answers.write_bytes(b"x"*(res.MAX_BYTES+1))
        with self.assertRaises(res.ContractError):
            questionnaire.configure(self.root,answers)

    def test_interactive_cancel_and_skip(self):
        self.init()
        with patch("sys.stdin.isatty",return_value=True),patch("builtins.input",side_effect=EOFError),contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(res.ContractError,"cancelled"):
                questionnaire.configure(self.root,apply=True)
        with patch("sys.stdin.isatty",return_value=True),patch("builtins.input",return_value=""),contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(questionnaire.configure(self.root,apply=True)["applied"])
        answers=["",]*(len(questionnaire.questions(project.load(self.root)))+2)
        answers[:2]=['{"id":"demo","name":"Demo","description":"Test"}',"Maintainer"]
        with patch("sys.stdin.isatty",return_value=True),patch("builtins.input",side_effect=answers),contextlib.redirect_stderr(io.StringIO()):
            result=questionnaire.configure(self.root,apply=True)
            self.assertTrue(result["applied"])

    def test_python_discovery_exact_and_conflicting(self):
        self.write(".python-version",b"3.12.10\n")
        self.write("pyproject.toml",b'[tool.uv]\nrequired-version="==0.7.22"\n[tool.pytest.ini_options]\n[tool.ruff]\n')
        self.write("uv.lock",b"version=1")
        proposal=project.discover(self.root)
        record=proposal["bundle"]["environment"]["runtimes"]
        self.assertEqual(record["status"],"inferred")
        self.assertEqual(record["value"][0]["package_manager"]["name"],"uv")
        self.assertEqual(len(proposal["bundle"]["verification"]["checks"]["value"]),2)
        self.write("pyproject.toml",b'[tool.uv]\nrequired-version="==0.7.22"\n[tool.aet]\npackage-manager="pip@25.1.1"\n')
        self.assertEqual(project.discover(self.root)["bundle"]["environment"]["runtimes"]["status"],"unknown")
        self.write("pyproject.toml",b"invalid = [")
        with self.assertRaises(res.ContractError):
            project.discover(self.root)
        self.write("pyproject.toml",b'[tool.aet]\npackage-manager="pip@25.1.1"\n[tool.mypy]\n')
        self.write("requirements.txt",b"")
        record=project.discover(self.root)["bundle"]["verification"]["checks"]["value"][0]
        self.assertEqual(record["command"]["argv"],["python","-m","mypy","."])

    def test_cli_recover_and_configure(self):
        self.init()
        with contextlib.redirect_stdout(io.StringIO()) as out,patch("sys.stdin.isatty",return_value=False):
            self.assertEqual(cli.main(["--project",str(self.root),"configure"]),0)
        self.assertIn("questions",json.loads(out.getvalue()))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["--project",str(self.root),"recover","--apply"]),0)
        self.assertFalse(json.loads(out.getvalue())["pending"])


class FakeHarness:
    def capabilities(self):
        return harness.Capabilities("fake","1.0",True,True,True,True,True,True)
    def start(self,request):
        return harness.Session(request.request_id,"session-"+request.request_id)
    def events(self,session,*,after,limit):
        return (harness.Event(session.session_id,1,"started","untrusted"),) if after==0 and limit>0 else ()
    def result(self,session):
        return None
    def cancel(self,session):
        pass
    def close(self,session):
        pass


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.adapter=FakeHarness()
        self.cap=self.adapter.capabilities()
        self.req=harness.Request("req","run",harness.Role.IMPLEMENTER,"model","task","sha256:"+"a"*64,"sha256:"+"b"*64,"opaque",30,100,20)
        self.session=self.adapter.start(self.req)
        self.result=harness.Result("req",self.session.session_id,self.req.snapshot_digest,harness.Outcome.COMPLETED,"candidate",50,10)
    def test_contract_fresh_sessions_and_events(self):
        self.assertIsInstance(self.adapter,harness.Harness)
        self.assertEqual(harness.validate_request(self.req,self.cap),self.req)
        self.assertEqual(harness.validate_session(self.req,self.session,set()),self.session)
        review=dataclasses.replace(self.req,request_id="review",role=harness.Role.REVIEWER)
        s=self.adapter.start(review)
        harness.validate_request(review,self.cap)
        harness.validate_session(review,s,{self.session.session_id})
        self.assertEqual(self.adapter.events(s,after=0,limit=1)[0].session_id,s.session_id)
        self.assertEqual(self.adapter.events(s,after=1,limit=1),())
        self.assertIsNone(self.adapter.result(s))
        self.adapter.cancel(s)
        self.adapter.close(s)
        with self.assertRaisesRegex(res.ContractError,"reused"):
            harness.validate_session(review,dataclasses.replace(s,session_id=self.session.session_id),{self.session.session_id})
        for bad in (dataclasses.replace(s,request_id="wrong"),dataclasses.replace(s,session_id="")):
            with self.assertRaises(res.ContractError):
                harness.validate_session(review,bad,set())
    def test_request_rejections(self):
        for field,value in (("role","reviewer"),("task",""),("snapshot_digest","bad"),("policy_digest","bad"),
                            ("max_tokens",0),("max_seconds",True),("workspace_handle",None)):
            with self.assertRaises(res.ContractError):
                harness.validate_request(dataclasses.replace(self.req,**{field:value}),self.cap)
        for field in ("external_sandbox","fresh_sessions","cancellation","usage_reporting","structured_results"):
            with self.assertRaises(res.ContractError):
                harness.validate_request(self.req,dataclasses.replace(self.cap,**{field:False}))
        review=dataclasses.replace(self.req,role=harness.Role.REVIEWER)
        with self.assertRaises(res.ContractError):
            harness.validate_request(review,dataclasses.replace(self.cap,readonly_workspace=False))
    def test_results_not_authority(self):
        self.assertEqual(harness.validate_result(self.req,self.session,self.result),self.result)
        for field,value in (("request_id","bad"),("session_id","bad"),("input_snapshot_digest","bad"),
                            ("outcome","approved"),("output",None),("reported_tokens",101),("reported_cost_cents",None),
                            ("reported_tokens",True),("reported_cost_cents",-1)):
            with self.assertRaises(res.ContractError):
                harness.validate_result(self.req,self.session,dataclasses.replace(self.result,**{field:value}))
        failure=dataclasses.replace(self.result,outcome=harness.Outcome.TIMED_OUT,reported_tokens=None,reported_cost_cents=None)
        self.assertEqual(harness.validate_result(self.req,self.session,failure),failure)

    def test_event_validation(self):
        event=harness.Event(self.session.session_id,1,"progress","data")
        self.assertEqual(harness.validate_events(self.session,(event,),after=0,limit=1),1)
        self.assertEqual(harness.validate_events(self.session,(),after=1,limit=1),1)
        for events,after,limit in (((event,),1,1),((event,event),0,2),
                                  ((event,),0,0),((event,),-1,1),((event,event),0,1),
                                  ((dataclasses.replace(event,session_id="bad"),),0,1),
                                  ((dataclasses.replace(event,kind=""),),0,1),
                                  ((dataclasses.replace(event,message=None),),0,1)):
            with self.assertRaises(res.ContractError):
                harness.validate_events(self.session,events,after=after,limit=limit)
