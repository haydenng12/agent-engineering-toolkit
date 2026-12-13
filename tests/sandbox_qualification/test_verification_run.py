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

            cases = ((0, "print(42)"), (1, "print('passed 900 tests')"),
                     (2, "import sys; print('AET_CREDENTIAL_CANARY_fixture',file=sys.stderr); print(42)"),
                     (2, "import sys; print(42, flush=True); sys.stderr.write('x'*2097152)"),
                     (2, "print(42)"))
            for index, (expected, text) in enumerate(cases):
                source.write_text(text + "\n")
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
                options = ["--approved-plan", approved, "--challenge", uuid.uuid4().hex, "--allowed-signers", allowed]
                run_args = ["--grant", grant_path, "--state", state, "--signing-key", key,
                            "--apply", *context_args, *options]
                if index == 0:
                    source.write_text("print('substituted')\n")
                    cli("run", *run_args, expected=2)
                    source.write_text(text + "\n")
                run = cli("run", *run_args, expected=expected)
                checked = cli("check", "--evidence", run["evidence"], *options, expected=expected)
                if index == 0:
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
                if index == 3:
                    statement = json.loads(Path(run["evidence"]).read_text())["attestation"]["statement"]
                    self.assertEqual(statement["checks"][0]["process"]["outcome"], "output_limit")
                self.assertNotIn("AET_CREDENTIAL_CANARY_fixture", Path(run["evidence"]).read_text())
                self.assertEqual(checked["verdict"], ["passed", "failed", "blocked"][expected])
