"""Real test-only SSH keys and mutations of finalized protected statements."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from aet import verification as v, verification_evidence as e
from aet.environment_contract import digest
from contracts import res


def rules():
    return {"version": 1, "project": "example", "revision": "v1", "criteria": "v1", "signer": "ci",
            "max_age": 90, "context": None, "stage": None, "mode": "quick",
            "checks": [{"id": "answer", "argv": ["/usr/local/bin/python", "-I", "/workspace/main.py"],
                        "stdout_sha256": "sha256:" + hashlib.sha256(b"42\n").hexdigest()}]}


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.key = self.directory / "testkey"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        self.allowed = self.directory / "signers"
        self.allowed.write_text("ci " + self.key.with_suffix(".pub").read_text())
        self.rules = v.policy(rules())
        self.plan = {"policy": digest(self.rules)}
        self.nonce = "cd" * 16
        self.statement = {"version": 1, "started": 995, "finished": 999, "challenge": self.nonce,
                          "plan": digest(self.plan), "provision": e.SUCCESS.copy(), "checks": [{
                              "definition": digest(self.rules["checks"][0]), "process": e.SUCCESS.copy(),
                              "stdout_sha256": self.rules["checks"][0]["stdout_sha256"]}], "verdict": "passed"}

    def check(self, bundle, **options):
        args = dict(planned=self.plan, policy=self.rules, nonce=self.nonce, signers=self.allowed, now=1000)
        return e.verify(bundle, **{**args, **options})

    def test_signature_trust_freshness_and_publication(self):
        bundle = e.sign(self.statement, self.key)
        e.publish(self.directory, bundle)
        self.assertTrue(self.check(e.load(self.directory / "evidence.json"))["accepted"])
        with self.assertRaises(FileExistsError):
            e.publish(self.directory, bundle)
        for options in ({"planned": {}}, {"policy": {**self.rules, "revision": "v2"}},
                        {"nonce": "ab"*16}, {"now": 998}, {"now": 1086}):
            with self.subTest(options=options), self.assertRaises(res.ContractError):
                self.check(bundle, **options)
        broken = copy.deepcopy(bundle)
        broken["statement"]["started"] -= 1
        with self.assertRaises(res.ContractError):
            self.check(broken)
        for sig in ("", "bogus", None):
            with self.assertRaises(res.ContractError):
                self.check({**bundle, "signature": sig})
        self.allowed.write_text("other " + self.key.with_suffix(".pub").read_text())
        with self.assertRaises(res.ContractError):
            self.check(bundle)

    def test_signed_inconsistent_and_negative_observations(self):
        for key, value in (("bound", False), ("closed", False), ("startup_error", True), ("exit", False),
                           ("exit", 1), ("outcome", "timed_out"), ("outcome", "skipped")):
            with self.subTest(key=key, value=value):
                st = copy.deepcopy(self.statement)
                st["checks"][0]["process"][key] = value
                with self.assertRaises(res.ContractError):
                    self.check(e.sign(st, self.key))
        result = self.statement["checks"][0]
        for checks in ([], [result, result], [{**result, "definition": "x"}],
                       [{**result, "stdout_sha256": digest("fabricated success")}]):
            with self.assertRaises(res.ContractError):
                self.check(e.sign({**self.statement, "checks": checks}, self.key))
        result["stdout_sha256"] = digest("wrong answer")
        self.statement["verdict"] = "failed"
        self.assertFalse(self.check(e.sign(self.statement, self.key))["accepted"])
        self.statement.update(provision={**e.SUCCESS, "bound": False}, checks=[], verdict="blocked")
        self.assertEqual(self.check(e.sign(self.statement, self.key))["verdict"], "blocked")

    def test_policy_and_bounded_json(self):
        for field, value in (("version", True), ("project", "*"), ("max_age", 0), ("mode", "all"),
                             ("context", "x"), ("stage", "verifier"), ("checks", []), ("extra", True)):
            with self.subTest(field=field), self.assertRaises(res.ContractError):
                v.policy({**self.rules, field: value})
        entry = self.rules["checks"][0]
        for checks in ([entry, entry], [{**entry, "argv": ["python"]}],
                       [{**entry, "stdout_sha256": "sha256:"+hashlib.sha256(b"").hexdigest()}]):
            with self.assertRaises(res.ContractError):
                v.policy({**self.rules, "checks": checks})
        path = self.directory / "bad"
        for raw in (b'{"a":1,"a":2}', b'NaN', b'{}x', b'x' * (e.LIMIT+1)):
            path.write_bytes(raw)
            with self.assertRaises(res.ContractError):
                e.load(path)
