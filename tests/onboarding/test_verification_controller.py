"""Controller state transitions with only the workload boundary substituted."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from aet import cli, context_workspace, project, verification_cli as vc
from aet import verification_evidence as e
from aet.environment_contract import digest
from contracts import res
from test_sandbox import grant_dict
from test_verification import rules


class ControllerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name).resolve()
        self.root = self.parent / "project"
        self.root.mkdir()
        (self.root / "src").mkdir()
        self.source = self.root / "src/main.py"
        self.source.write_bytes(b"print(42)\n")
        self.bundle = res.load_bundle(Path(__file__).resolve().parents[2] / "fixtures/res-v1/service-project")
        for field in ("runtimes", "services", "setup", "migrations", "seed"):
            self.bundle["environment"][field]["value"] = []
        for c in self.bundle["verification"]["checks"]["value"]:
            c.update(runtime_ids=[], service_ids=[], command={"cwd":"src","argv":["python","main.py"],"timeout_seconds":10})
        project.initialize(self.root, {"bundle":self.bundle,"sources":{},"locations":[]}, apply=True)
        self.grant = self.parent / "grant"
        self.grant.write_text(json.dumps({**grant_dict(),"runtime":"runsc","files":["src/main.py"],"writable":[]}))
        self.policy = self.parent / "rules"
        self.rules = rules()
        self.policy.write_text(json.dumps(self.rules))
        self.commit = "a"*40
        self.start_patch("aet.verification.controller", return_value={"version":"fixture", "distribution":digest("fixture")})
        self.git = self.start_patch("aet.sandbox_git.git_read", side_effect=self.git_object)
        self.nonce = uuid.uuid4().hex

    def start_patch(self, name, **kwargs):
        ctx = patch(name, **kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def git_object(self, root, args, maximum):
        if args[0] == "rev-parse":
            return self.commit.encode()
        if args[-1] == "src/main.py":
            blob = hashlib.sha1(b"blob 10\0print(42)\n").hexdigest()
            return ("100644 blob " + blob + "\tsrc/main.py\0").encode()
        return b""

    def invoke(self, operation, *args, expected=0):
        output = io.StringIO()
        error = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = cli.main(["--project",str(self.root),"verification",operation,"--policy",str(self.policy),*map(str,args)])
        self.assertEqual(code, expected, output.getvalue() + error.getvalue())
        return json.loads(output.getvalue()) if output.getvalue() else None

    def plan(self, **kwargs):
        return self.invoke("plan","--grant",self.grant,**kwargs)

    def test_git_source_status_and_policy(self):
        self.assertFalse(self.invoke("policy")["authorized"])
        self.assertEqual(self.plan()["plan"]["working_inputs"], {"src/main.py":"unchanged"})
        self.source.write_text("different bytes")
        self.assertEqual(self.plan()["plan"]["working_inputs"], {"src/main.py":"modified"})
        self.git.side_effect = lambda root, args, size: self.commit.encode() if args[0]=="rev-parse" else b""
        self.assertEqual(self.plan()["plan"]["working_inputs"], {"src/main.py":"untracked"})
        self.git.side_effect = lambda root, args, size: (self.commit.encode() if args[0]=="rev-parse"
                                    else b"160000 commit gitlink" if args[-1]=="src" else b"")
        self.plan(expected=2)
        with patch("aet.verification.res.readiness", return_value={"blockers":["missing"]}):
            self.plan(expected=2)
        with patch("aet.verification.environment.plan", return_value={"manifest_sha256":digest("changed")}):
            self.plan(expected=2)
        self.source.write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
        self.plan(expected=2)
        self.source.write_bytes(b"fixture")
        (self.source.parent / ".git").mkdir()
        self.plan(expected=2)
        (self.source.parent / ".git").rmdir()
        self.git.side_effect = lambda root, args, size: self.commit.encode() if args[0]=="rev-parse" else b"120000 blob bad\tsrc/main.py\0"
        self.plan(expected=2)
        self.commit="invalid"
        self.plan(expected=2)
        self.grant.write_text(json.dumps(grant_dict()))
        self.plan(expected=2)

    def test_approval_run_inspection_and_recovery_boundaries(self):
        import subprocess
        key = self.parent / "key"
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        allowed = self.parent / "allowed"
        allowed.write_text("ci " + key.with_suffix(".pub").read_text())
        approved = self.plan()
        planned = approved["plan"]
        context_dir = self.parent / "context"
        task = self.parent / "task"
        task.write_text(json.dumps(dict(task="verify",criteria=[["a","check"]],snapshot=planned["snapshot"],
                                        policy=planned["policy"],evidence=[],prior_findings=[])))
        wf = self.parent / "workflow"
        wf.write_text(json.dumps({"version":1,"name":"verify","references":[],"stages":[
            {"id":"01_explore","role":"explorer","requires":[],"guidance":"inspect"},
            {"id":"02_verify","role":"verifier","requires":["01_explore"],"guidance":"verify"}]}))
        opts=dict(workflow_path=wf,stage_id="01_explore")
        lock=context_workspace.plan(self.root,"explorer",task,["src/main.py"],**opts)
        context_workspace.prepare(self.root,"explorer",task,["src/main.py"],32768,context_dir,lock["context_sha256"],**opts)
        self.invoke("plan","--grant",self.grant,"--context",context_dir,expected=2)
        self.rules.update(context=lock["context_sha256"],stage="02_verify")
        self.policy.write_text(json.dumps(self.rules))
        self.plan(expected=2)
        approved=self.invoke("plan","--grant",self.grant,"--context",context_dir)
        planned=approved["plan"]
        options=["--approved-plan",approved["plan_sha256"],"--challenge",self.nonce,"--allowed-signers",allowed]
        runopts=["--grant",self.grant,"--context",context_dir,"--state",self.parent/"state","--signing-key",key,"--apply"]
        def state(root, path):
            path.mkdir(mode=0o700,exist_ok=True)
            return path
        self.start_patch("aet.sandbox.init_state",side_effect=state)
        def workload(root,state,grant,role,argv,**kwargs):
            rec={"name":"aet-"+uuid.uuid4().hex,"outcome":"completed","cleanup_confirmed":True,"state":"closed",
                 "exit_code":0,"snapshot":kwargs["expected_snapshot"],"grant_sha256":kwargs["expected_grant"],
                 "duration_seconds":0,"backend":{"image":grant.image,"runtime":"runsc",
                 "runtime_sha256":kwargs["expected_runtime_sha256"]}}
            if "environment_lock" in kwargs:
                rec["environment_lock_sha256"]=kwargs["environment_lock"]["lock_sha256"]
            else:
                kwargs["stream_sink"]("stdout", b"42\n")
            return rec
        execute=self.start_patch("aet.sandbox.execute",side_effect=workload)
        self.invoke("run",*runopts,*options,"--approved-plan",digest("wrong"),expected=2)
        execute.assert_not_called()
        gate = self.parent / "gate"
        gateopts = ["--ledger", gate, "--candidate", self.commit, "--approved-plan", approved["plan_sha256"]]
        self.invoke("issue", *gateopts, expected=2)
        gate.mkdir(mode=0o700)
        ticket = self.invoke("issue", *gateopts)
        options[3] = ticket["challenge"]
        run=self.invoke("run",*runopts,*options)
        self.assertEqual(execute.call_count,2)
        decide = [*gateopts, *options[2:], "--evidence", run["evidence"]]
        self.invoke("decide", *decide, "--candidate", "b"*40, expected=2)
        self.assertTrue(self.invoke("decide", *decide)["accepted"])
        self.invoke("decide", *decide, expected=2)
        self.assertTrue(self.invoke("check", "--evidence", run["evidence"], *options)["accepted"])
        self.invoke("check", "--evidence", run["evidence"], *options, "--approved-plan", digest("other"), expected=2)
        self.invoke("run",*runopts,*options,expected=2)
        export=self.parent/"export"
        export.mkdir()
        check=["--evidence",run["evidence"],*options,"--export-dir",export]
        handoff, ledger = self.parent / "handoff", self.parent / "ledger"
        combined = [*check, "--stage-dir", handoff, "--consume-in", ledger]
        self.invoke("check", *check, "--stage-dir", self.root, expected=2)
        self.invoke("check", *check, "--stage-dir", handoff, "--consume-in", self.root, expected=2)
        self.assertEqual(list(export.iterdir()), [])
        self.assertFalse(list(handoff.glob("02_verify-*")))
        publish = e.publish
        def fail_redemption(directory, *args, **kwargs):
            if directory == ledger:
                raise OSError("disk full")
            return publish(directory, *args, **kwargs)
        with patch.object(e, "publish", side_effect=fail_redemption):
            self.invoke("check", *combined, expected=2)
        self.assertEqual(len(list(export.iterdir())), 1)
        self.assertEqual(len(list(handoff.glob("02_verify-*"))), 1)
        self.assertEqual(list(ledger.iterdir()), [])
        summary = self.invoke("check", *combined)
        self.assertTrue(summary["consumed"])
        self.assertTrue((Path(summary["stage_directory"])/"check.md").is_file())
        self.invoke("check",*check,"--consume-in",self.parent/"ledger",expected=2)
        stage = Path(summary["stage_directory"])
        for filename in ("check.md", "evidence.json"):
            content = (stage / filename).read_bytes()
            (stage / filename).write_bytes(b"changed")
            self.invoke("check", *check, "--stage-dir", handoff, expected=2)
            self.assertEqual((stage / filename).read_bytes(), b"changed")
            (stage / filename).write_bytes(content)
        Path(summary["export"]).write_text("{}")
        self.invoke("check",*check,expected=2)
        interrupted = uuid.uuid4().hex
        with patch.object(e, "sign", side_effect=OSError("interrupted")):
            self.invoke("run", *runopts, *options, "--challenge", interrupted, expected=2)
        reserved = self.parent / "state" / ("verification-" + interrupted)
        self.assertTrue(reserved.is_dir())
        self.assertFalse((reserved / "evidence.json").exists())
        self.invoke("run", *runopts, *options, "--challenge", interrupted, expected=2)

        for stop_at in (1, 2):
            execute.reset_mock()
            def unclosed(*args, **kwargs):
                record = workload(*args, **kwargs)
                if execute.call_count == stop_at:
                    record["cleanup_confirmed"] = False
                return record
            execute.side_effect = unclosed
            result = self.invoke("run", *runopts, *options, "--challenge", uuid.uuid4().hex, expected=2)
            self.assertEqual(result["verdict"], "blocked")
            self.assertEqual(execute.call_count, stop_at)

        def moved_head(*args, **kwargs):
            record = workload(*args, **kwargs)
            self.commit = "b"*40
            return record
        execute.side_effect = moved_head
        with patch.object(e, "sign") as signer:
            self.invoke("run", *runopts, *options, "--challenge", uuid.uuid4().hex, expected=2)
            signer.assert_not_called()
        self.source.write_bytes(b"changed")
        self.invoke("plan","--grant",self.grant,"--context",context_dir,expected=2)

    def test_authority_paths_and_segmented_output(self):
        with self.assertRaises(res.ContractError):
            vc.trusted_file(self.root,self.source)
        with self.assertRaises(res.ContractError):
            vc.trusted_file(self.root,self.parent)
        if os.name=="posix":
            shared = self.parent / "shared"
            shared.mkdir()
            shared.chmod(0o777)
            with self.assertRaises(res.ContractError):
                vc.trusted_parent(self.root, shared / "ledger")
            self.policy.chmod(0o666)
            with self.assertRaises(res.ContractError):
                vc.trusted_file(self.root,self.policy)
            self.policy.chmod(0o644)
            with self.assertRaises(res.ContractError):
                vc.trusted_file(self.root,self.policy,private=True)
        for value in (b'{"v":NaN}', b'['*60+b'0'+b']'*60):
            self.policy.write_bytes(value)
            with self.assertRaises(res.ContractError):
                e.load(self.policy)
