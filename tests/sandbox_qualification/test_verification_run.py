"""Installed-controller acceptance path using a disposable Git repository and gVisor."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

from aet import project, context_workspace
from contracts import res


class ProtectedRunTests(unittest.TestCase):
    def exercise_template(self, parent, key, allowed, policy_path, grant_path, candidate, approved, expected, invoke):
        """Execute the actual handoff step against the installed CLI and a disposable collector."""
        import shutil
        import yaml
        template = Path(__file__).resolve().parents[2] / "docs/examples/verification/protected-workflow.yml"
        script = yaml.safe_load(template.read_text())["jobs"]["verify"]["steps"][-1]["run"]
        authority = parent / "authority" / "verification"
        authority.mkdir(parents=True, exist_ok=True)
        for path, name in ((policy_path, "policy.json"), (grant_path, "grant.json"), (allowed, "allowed_signers")):
            shutil.copyfile(path, authority / name)
        if expected == 0:
            shutil.copytree(parent / "context", authority / "context")
        elif (authority / "context").exists():
            shutil.rmtree(authority / "context")
        collector = authority / "collect"
        collector.write_text("""#!/bin/bash
set -eu
[[ -z "${SIGNING_KEY+x}" && "$1" == "$EXPECTED_COMMIT" && "$2" == "$APPROVAL" && "$3" == "$CHALLENGE" ]]
cat > "$RUNNER_TEMP/collected.json"
""")
        collector.chmod(0o700)
        with tempfile.TemporaryDirectory(dir=parent) as temp:
            ledger = Path(temp) / "decisions"
            ledger.mkdir(mode=0o700)
            scope = ["--ledger", ledger, "--candidate", candidate, "--approved-plan", approved]
            issue = invoke("issue", *scope)
            self.assertEqual(issue.returncode, 0, issue.stderr)
            nonce = json.loads(issue.stdout)["challenge"]
            env = dict(PATH=os.environ["PATH"], GITHUB_WORKSPACE=str(parent), RUNNER_TEMP=temp,
                       EXPECTED_COMMIT=candidate, APPROVAL=approved, CHALLENGE=nonce,
                       SIGNING_KEY=key.read_text().strip())
            result = subprocess.run(["bash", "-c", script], cwd=temp, env=env, timeout=150,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
            decision = invoke("decide", *scope, "--challenge", nonce, "--allowed-signers", allowed,
                              "--evidence", Path(temp) / "collected.json")
            self.assertEqual(decision.returncode, expected, decision.stderr)
            self.assertEqual(json.loads(decision.stdout)["verdict"], ["passed", "failed", "blocked"][expected])

    def test_black_box_verdicts(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            root = parent / "candidate"
            root.mkdir()
            app = root / "app"
            app.mkdir()
            source = app / "answer.py"
            source.write_text("print(42)\n")
            bundle = res.load_bundle(Path(__file__).resolve().parents[2] / "fixtures/res-v1/service-project")
            for field in ("runtimes", "services", "setup", "migrations", "seed"):
                bundle["environment"][field]["value"] = []
            for c in bundle["verification"]["checks"]["value"]:
                c.update(runtime_ids=[], service_ids=[], command={"argv": ["python", "-c", "pass"],
                         "cwd": "app", "timeout_seconds": 10})
            project.initialize(root, {"bundle": bundle, "sources": {}, "locations": []}, apply=True)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "app"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=AET", "-c", "user.email=aet@example.org",
                            "commit", "-qm", "fixture"], check=True)
            state = parent / "state"
            grant = {"version": 1, "image": os.environ["AET_SANDBOX_TEST_IMAGE"], "runtime": "runsc",
                     "roles": ["implementer", "reviewer"], "files": ["app/answer.py"], "writable": [],
                     "seconds": 30, "cleanup_seconds": 15, "memory_mib": 512, "cpu_millicores": 500,
                     "pids": 128, "disk_mib": 24, "log_mib": 1}
            grant_path = parent / "grant"
            grant_path.write_text(json.dumps(grant))
            policy = {"version": 1, "project": "fixture", "revision": "v1", "criteria": "answer",
                      "runtime_sha256": "sha256:" + hashlib.sha256(Path("/usr/local/bin/runsc").read_bytes()).hexdigest(),
                      "signer": "test", "max_age": 300, "mode": "quick", "context": None, "stage": None,
                      "checks": [{"id": "answer", "argv": ["/usr/local/bin/python", "-I", "/workspace/app/answer.py"],
                                  "stdout_sha256": "sha256:" + hashlib.sha256(b"42\n").hexdigest()}]}
            policy_path = parent / "policy.json"
            policy_path.write_text(json.dumps(policy))
            key = parent / "key"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            allowed = parent / "allowed"
            allowed.write_text("test " + key.with_suffix(".pub").read_text())

            def invoke(command, *args):
                return subprocess.run([sys.executable, "-I", "-m", "aet.cli", "--project", str(root),
                                         "verification", command, "--policy", str(policy_path), *map(str, args)],
                                        capture_output=True, cwd=parent, text=True, timeout=120)

            def cli(command, *args, expected=0):
                result = invoke(command, *args)
                self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
                return json.loads(result.stdout) if result.stdout else None

            gate = parent / "decisions"
            gate.mkdir(mode=0o700)
            cases = ((0, "print(42)"), (1, "print('passed 900 tests')"),
                     (2, "import sys; print('AET_CREDENTIAL_CANARY_fixture',file=sys.stderr); print(42)"),
                     (2, "import sys; print(42, flush=True); sys.stderr.write('x'*2097152)"),
                     (2, "print(42)"))
            for index, (expected, text) in enumerate(cases):
                source.write_text(text + "\n")
                if index:
                    subprocess.run(["git", "-C", str(root), "-c", "user.name=AET", "-c", "user.email=aet@example.org",
                                    "commit", "-qam", "fixture case"], check=True)
                candidate = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
                if index == 4:
                    grant_path.write_text(json.dumps({**grant, "image": "sha256:" + "a"*64}))
                policy.update(context=None, stage=None)
                policy_path.write_text(json.dumps(policy))
                spec = cli("plan", "--grant", grant_path)
                context_args = []
                if index == 0:
                    task = parent / "task.json"
                    task.write_text(json.dumps({"criteria": [["value", "Print the answer"]], "task": "Check output",
                                    "snapshot": spec["plan"]["snapshot"], "policy": spec["plan"]["policy"],
                                    "evidence": [], "prior_findings": []}))
                    workflow = parent / "workflow.json"
                    workflow.write_text(json.dumps({"version": 1, "name": "Answer", "references": [],
                        "stages": [{"id": "01_explore", "role": "explorer", "requires": [], "guidance": "Inspect"},
                                   {"id": "02_verify", "role": "verifier", "requires": ["01_explore"], "guidance": "Verify"}]}))
                    options = dict(stage_id="01_explore", workflow_path=workflow)
                    lock = context_workspace.plan(root, "explorer", task, **options)
                    workspace = parent / "context"
                    context_workspace.prepare(root, "explorer", task, [], 32768, workspace, lock["context_sha256"], **options)
                    policy.update(context=lock["context_sha256"], stage="02_verify")
                    policy_path.write_text(json.dumps(policy))
                    context_args = ["--context", workspace]
                    spec = cli("plan", "--grant", grant_path, *context_args)
                approved = spec["plan_sha256"]
                if index < 3:
                    self.exercise_template(parent, key, allowed, policy_path, grant_path, candidate, approved, expected, invoke)
                scope = ["--ledger", gate, "--candidate", candidate]
                ticket = cli("issue", *scope, "--approved-plan", approved)
                options = ["--approved-plan", approved, "--challenge", ticket["challenge"], "--allowed-signers", allowed]
                run_args = ["--grant", grant_path, "--state", state, "--signing-key", key,
                            "--apply", *context_args, *options]
                if index == 0:
                    source.write_text("print('substituted')\n")
                    cli("run", *run_args, expected=2)
                    source.write_text(text + "\n")
                    bad_key = parent / "invalid-key"
                    bad_key.write_text("invalid signing fixture")
                    bad_key.chmod(0o600)
                    interrupted = uuid.uuid4().hex
                    invalid = invoke("run", *run_args, "--challenge", interrupted, "--signing-key", bad_key)
                    self.assertEqual(invalid.returncode, 2)
                    self.assertIn("OpenSSH signature or signer authorization failed", invalid.stderr)
                    reserved = state / ("verification-" + interrupted)
                    self.assertTrue(reserved.is_dir())
                    self.assertFalse((reserved / "evidence.json").exists())
                    cli("run", *run_args, "--challenge", interrupted, expected=2)
                run = cli("run", *run_args, expected=expected)
                checked = cli("check", "--evidence", run["evidence"], *options, expected=expected)
                if index == 0:
                    altered = parent / "altered.json"
                    changed = json.loads(Path(run["evidence"]).read_text())
                    changed["attestation"]["statement"]["receipts"].pop()
                    altered.write_text(json.dumps(changed))
                    cli("decide", *scope, *options, "--evidence", altered, expected=2)
                    cli("decide", *scope, *options, "--candidate", "b"*40, "--evidence", run["evidence"], expected=2)
                    self.assertFalse((gate / (ticket["challenge"] + ".json")).exists())
                    exported = parent / "export"
                    exported.mkdir()
                    check_args = ["--evidence", run["evidence"], *options]
                    checked = cli("check", *check_args, "--export-dir", exported, "--consume-in", parent / "ledger",
                                  "--stage-dir", parent / "handoff")
                    self.assertTrue(checked["consumed"])
                    self.assertIn("Verdict passed", (Path(checked["stage_directory"]) / "check.md").read_text())
                    cli("check", *check_args, "--consume-in", parent / "ledger", expected=2)
                    race = parent / "race"
                    race.mkdir(mode=0o700)
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        results = list(pool.map(lambda _: invoke("check", *check_args, "--consume-in", race), range(2)))
                    self.assertEqual(sorted(r.returncode for r in results), [0, 2])
                    self.assertTrue(json.loads(next(r.stdout for r in results if r.returncode == 0))["consumed"])
                    self.assertIn("already exists", next(r.stderr for r in results if r.returncode == 2))
                decision_args = [*scope, *options, "--evidence", run["evidence"]]
                if index == 0:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        attempts = list(pool.map(lambda _: invoke("decide", *decision_args), range(2)))
                    self.assertEqual(sorted(a.returncode for a in attempts), [0, 2])
                    decision = json.loads(next(a.stdout for a in attempts if a.returncode == 0))
                else:
                    decision = cli("decide", *decision_args, expected=expected)
                self.assertTrue(decision["consumed"])
                self.assertEqual(decision["accepted"], expected == 0)
                self.assertEqual(decision["candidate"], candidate)
                stored = json.loads((gate / (ticket["challenge"] + ".json")).read_text())
                self.assertEqual(stored["package"], json.loads(Path(run["evidence"]).read_text()))
                self.assertEqual(stored["decision"]["verdict"], checked["verdict"])
                if index == 3:
                    statement = json.loads(Path(run["evidence"]).read_text())["attestation"]["statement"]
                    self.assertEqual(statement["checks"][0]["process"]["outcome"], "output_limit")
                self.assertNotIn("AET_CREDENTIAL_CANARY_fixture", Path(run["evidence"]).read_text())
                self.assertEqual(checked["verdict"], ["passed", "failed", "blocked"][expected])
