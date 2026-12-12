"""Installed-controller acceptance path using a disposable Git repository and gVisor."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

from aet import project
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

            def cli(command, *args, expected=0):
                result = subprocess.run([sys.executable, "-I", "-m", "aet.cli", "--project", str(root),
                                         "verification", command, "--policy", str(policy_path), *map(str, args)],
                                        capture_output=True, cwd=parent, text=True, timeout=120)
                self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
                return json.loads(result.stdout)

            for expected, text in ((0, "print(42)"), (1, "print('passed 900 tests')"), (2, "print(42)")):
                source.write_text(text + "\n")
                if expected == 2:
                    grant_path.write_text(json.dumps({**grant, "image": "sha256:" + "a"*64}))
                approved = cli("plan", "--grant", grant_path)["plan_sha256"]
                options = ["--approved-plan", approved, "--challenge", uuid.uuid4().hex, "--allowed-signers", allowed]
                run = cli("run", "--grant", grant_path, "--state", state, "--signing-key", key,
                          "--apply", *options, expected=expected)
                checked = cli("check", "--evidence", run["evidence"], *options, expected=expected)
                self.assertEqual(checked["verdict"], ["passed", "failed", "blocked"][expected])
