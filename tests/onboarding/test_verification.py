"""Real test-only SSH keys and mutations of finalized protected statements."""
import copy
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from aet import verification as v, verification_evidence as e
from dataclasses import asdict
from aet.environment_contract import Capabilities, digest, lock
from test_sandbox import grant_dict, parse
from contracts import res


def rules():
    return {"version": 1, "project": "example", "revision": "v1", "criteria": "v1", "signer": "ci",
            "max_age": 90, "runtime_sha256": digest("runsc"), "context": None, "stage": None, "mode": "quick",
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
        grant = parse({**grant_dict(), "runtime": "runsc", "files": ["src/main.py"]})
        source = [{"path": "src/main.py", "size": 1, "mode": 0o444, "sha256": hashlib.sha256(b"x").hexdigest()}]
        spec = dict(image=grant.image, runtime="runsc", topology="local", services=[], steps=[], runtimes=[],
                    manifest_sha256=digest("manifest"), snapshot_sha256=digest(source), grant_sha256=digest(asdict(grant)))
        env = lock(spec, grant, Capabilities("fixture", ("runsc",), ("local",)))
        self.plan = dict(version=1, run_seconds=60, project=self.rules["project"], policy=digest(self.rules),
                         suite=digest(self.rules["checks"]), baseline="a"*40, source=source,
                         working_inputs={"src/main.py":"unchanged"}, snapshot=digest(source), grant=digest("reader"),
                         manifest=spec["manifest_sha256"], environment=env, provision=digest(spec), context=None,
                         controller={"version":"fixture", "distribution":digest("controller")})
        rec = {"run": "aet-" + "a"*32, "image": grant.image, "runtime": "runsc",
               "runtime_sha256": digest("runsc"), "snapshot": digest(source),
               "grant": env["grant_sha256"], "lock": env["lock_sha256"], "elapsed_ms": 50}
        self.nonce = "cd" * 16
        self.statement = {"version": 1, "started": 995, "finished": 999, "run_elapsed_ms": 4000, "challenge": self.nonce,
                          "plan": digest(self.plan), "receipts": [rec, {**rec, "run": "aet-"+"b"*32,
                          "grant": digest("reader"), "lock": None}], "provision": e.SUCCESS.copy(), "checks": [{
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
                        {"nonce": "ab"*16}, {"now": 998}, {"now": 1086}, {"now": 1000.0}, {"now": "1000"}):
            with self.subTest(options=options), self.assertRaises(res.ContractError):
                self.check(bundle, **options)
        broken = copy.deepcopy(bundle)
        broken["statement"]["started"] -= 1
        with self.assertRaises(res.ContractError):
            self.check(broken)
        for sig in ("", "bogus", None, bundle["signature"] + "suffix"):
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
        self.statement["receipts"].pop()
        self.statement.update(provision={**e.SUCCESS, "bound": False}, checks=[], verdict="blocked")
        self.assertEqual(self.check(e.sign(self.statement, self.key))["verdict"], "blocked")

    def test_signed_missing_bindings_and_empty_policy_cannot_pass(self):
        plan = {**self.plan, "snapshot": None}
        st = copy.deepcopy(self.statement)
        st["plan"] = digest(plan)
        for receipt in st["receipts"]:
            receipt["snapshot"] = None
        with self.subTest("null snapshot"), self.assertRaises(res.ContractError):
            self.check(e.sign(st, self.key), planned=plan)
        policy = {**self.rules, "checks": []}
        plan = {**self.plan, "policy": digest(policy), "suite": digest([])}
        st = {**self.statement, "plan": digest(plan), "checks": [], "receipts": self.statement["receipts"][:1]}
        with self.subTest("empty suite"), self.assertRaises(res.ContractError):
            self.check(e.sign(st, self.key), planned=plan, policy=policy)
        with self.assertRaises(res.ContractError):
            e.challenge("a"*33)

    def test_plan_consistency_even_when_rehashed(self):
        for key, value in (("version", True), ("run_seconds", False), ("run_seconds", 0), ("baseline", ""), ("project", "other"),
                           ("suite", digest([])), ("working_inputs", {}), ("context", {}),
                           ("controller", {"version": "", "distribution": digest("code")})):
            plan = {**self.plan, key: value}
            with self.subTest(key=key), self.assertRaises(res.ContractError):
                self.check(e.sign({**self.statement, "plan": digest(plan)}, self.key), planned=plan)
        for change in ("images", "source", "files", "context"):
            plan = copy.deepcopy(self.plan)
            rules = dict(self.rules)
            env = plan["environment"]
            if change == "images":
                env["images"] = []
            elif change == "source":
                plan["source"][0]["mode"] = 0o777
                env["snapshot_sha256"] = plan["snapshot"] = digest(plan["source"])
            elif change == "files":
                env["resources"]["files"] = []
                env["grant_sha256"] = digest(env["resources"])
            else:
                rules.update(context=digest("context"), stage="02_verify")
                plan["policy"] = digest(rules)
            del env["lock_sha256"]
            env["lock_sha256"] = digest(env)
            with self.subTest(change=change), self.assertRaises(res.ContractError):
                e.validate_plan(plan, rules)

    def test_policy_and_bounded_json(self):
        for mismatch in ({"stage": "02_verify"}, {"context": digest("context")}):
            self.assertFalse(e.validator("policy").is_valid({**self.rules, **mismatch}))
        for overrides in ({"version": 1.0}, {"max_age": 1.0}, {"project": "example\n"},
                          {"stage": "02_verify"}, {"context": digest("context")}):
            with self.subTest(overrides=overrides), self.assertRaises(res.ContractError):
                v.policy({**self.rules, **overrides})
        for field, value in (("version", True), ("project", "*"), ("max_age", 0), ("runtime_sha256", None), ("mode", "all"),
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
    def test_every_binding_and_receipt_is_checked_after_signing(self):
        for index in (0, 1):
            for field, value in (("image", digest("other")), ("snapshot", digest("other")),
                                 ("runtime", "runc"), ("runtime_sha256", digest("other")),
                                 ("runtime_sha256", None), ("grant", digest("other")), ("lock", digest("other")),
                                 ("run", ""), ("elapsed_ms", -1)):
                st = copy.deepcopy(self.statement)
                st["receipts"][index][field] = value
                with self.subTest(index=index, field=field), self.assertRaises(res.ContractError):
                    self.check(e.sign(st, self.key))
        st = copy.deepcopy(self.statement)
        st["receipts"][1]["run"] = st["receipts"][0]["run"]
        with self.assertRaises(res.ContractError):
            self.check(e.sign(st, self.key))
        for key, val in (("run_elapsed_ms", True), ("run_elapsed_ms", 6000), ("version", 2), ("started", True), ("finished", 1), ("receipts", []), ("receipts", self.statement["receipts"][:1]),
                         ("verdict", "unknown"), ("provision", {})):
            with self.subTest(field=key), self.assertRaises(res.ContractError):
                self.check(e.sign({**self.statement, key: val}, self.key))

    def test_key_rotation_and_revocation(self):
        new_key = self.directory / "next-key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(new_key)], check=True)
        old, new = e.sign(self.statement, self.key), e.sign(self.statement, new_key)
        with self.assertRaises(res.ContractError):
            self.check(new)
        authorized = "ci " + new_key.with_suffix(".pub").read_text()
        self.allowed.write_text(self.allowed.read_text() + authorized)
        self.assertTrue(self.check(old)["accepted"] and self.check(new)["accepted"])
        self.allowed.write_text(authorized)
        with self.assertRaises(res.ContractError):
            self.check(old)
        self.assertTrue(self.check(new)["accepted"])

    def test_leak_marker_across_arbitrary_chunk_boundaries(self):
        for index in range(len(v.CanaryDetector.marker) + 1):
            detector = v.CanaryDetector()
            detector.observe("stderr", b"Authorization: " + detector.marker[:index])
            detector.observe("stdout", b"42\n")
            detector.observe("stderr", detector.marker[index:] + b"fixture")
            self.assertTrue(detector.detected)
        self.statement["checks"][0]["process"]["credential_canary"] = True
        with self.assertRaises(res.ContractError):
            self.check(e.sign(self.statement, self.key))

    def test_publication_race_and_interruption(self):
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        import os
        operation = "os.rename" if os.name == "nt" else "os.link"
        with patch(operation, side_effect=OSError("interrupted")), self.assertRaises(OSError):
            e.publish(self.directory, self.statement)
        self.assertFalse((self.directory / "evidence.json").exists())
        def attempt(value):
            try:
                e.publish(self.directory, {"value": value})
                return True
            except FileExistsError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(attempt, range(8)))
        self.assertEqual(outcomes.count(True), 1)
        self.assertEqual(e.load(self.directory / "evidence.json"), {"value": outcomes.index(True)})
    def test_finalization_rejects_contradictory_controller_records_before_signing(self):
        invalid = (("version", True), ("plan", ""), ("challenge", "unissued"), ("started", -1),
                   ("finished", True), ("checks", {}), ("receipts", None))
        for field, value in invalid:
            with self.subTest(field=field), self.assertRaises(res.ContractError):
                e.evaluate({**self.statement, field: value}, self.rules, self.plan)
        for field, value in (("outcome", "success"), ("outcome","failed"), ("exit", -1), ("closed", 1)):
            with self.subTest(field=field), self.assertRaises(res.ContractError):
                e.process({**e.SUCCESS, field:value})
        for proc, expected in (({"exit":3,"outcome":"failed"},"failed"),
                               ({"exit":None,"outcome":"cancelled"},"blocked"),
                               ({"closed":False},"blocked")):
            st=copy.deepcopy(self.statement)
            st["checks"][0]["process"].update(proc)
            self.assertEqual(e.evaluate(st,self.rules,self.plan),expected)
        st=copy.deepcopy(self.statement)
        st.update(checks=[],receipts=st["receipts"][:1])
        self.assertEqual(e.evaluate(st,self.rules,self.plan),"blocked")
        st=copy.deepcopy(self.statement)
        st["provision"]["closed"]=False
        with self.assertRaises(res.ContractError):
            e.evaluate(st,self.rules,self.plan)
        for field,value in (("elapsed_ms",-1),("runtime","runc"),("snapshot","not-a-digest")):
            st=copy.deepcopy(self.statement)
            st["receipts"][0][field]=value
            with self.subTest(field=field),self.assertRaises(res.ContractError):
                e.evaluate(st,self.rules,self.plan)

    def test_canonical_policy_and_signer_failure(self):
        import subprocess
        from unittest.mock import patch
        original=v.policy(rules())
        reordered=v.policy(dict(reversed(list(original.items()))))
        self.assertEqual(digest(original),digest(reordered))
        for field,value in (("id","another"),("argv",["/bin/false"]),("stdout_sha256",digest("other"))):
            changed=copy.deepcopy(original)
            changed["checks"][0][field]=value
            self.assertNotEqual(digest(original),digest(v.policy(changed)))
        with patch.object(e.subprocess,"run",side_effect=subprocess.TimeoutExpired("ssh-keygen",10)):
            with self.assertRaisesRegex(res.ContractError,"timed out"):
                e.sign(self.statement,self.key)
        with self.assertRaises(res.ContractError):
            e.publish(self.directory,{"large":"a"*e.LIMIT})
        with self.assertRaises(res.ContractError):
            e.load(self.directory)

    def test_controller_identity(self):
        from unittest.mock import Mock, patch
        dist = Mock(version="fixture", files=[Path("aet/verification.py"), Path("aet/worker.py")])
        worker = self.directory / "worker.py"
        worker.write_bytes(b"original")
        dist.locate_file.side_effect = lambda p: worker if Path(p).name == "worker.py" else Path(v.__file__)
        with patch.object(v.metadata, "distribution", return_value=dist):
            before = v.controller()
            worker.write_bytes(b"substituted")
            self.assertNotEqual(before, v.controller())
            dist.files = []
            with self.assertRaises(res.ContractError):
                v.controller()
        with patch.object(v.metadata, "distribution", side_effect=v.metadata.PackageNotFoundError):
            with self.assertRaises(res.ContractError):
                v.controller()

    def test_issued_decision_scope_freshness_and_race(self):
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        from aet import verification_gate as gate
        scope = gate.binding(self.rules, self.plan["baseline"], digest(self.plan))
        with self.assertRaises(res.ContractError):
            gate.binding(self.rules, "short", digest(self.plan))
        with patch("time.time", return_value=994):
            ticket = gate.issue(self.directory, scope)
        self.assertFalse(ticket["authorized"])
        nonce = ticket["challenge"]
        statement = dict(self.statement, challenge=nonce)
        package = dict(plan=self.plan, attestation=e.sign(statement, self.key))
        def decide(binding=scope, challenge=nonce, envelope=package):
            return gate.decide(self.directory, binding, self.rules, challenge, envelope, self.allowed)
        path = self.directory / (nonce + ".json")
        with patch("time.time", return_value=1000):
            with self.assertRaises(FileNotFoundError):
                decide(challenge="00"*32)
            for field, value in (("candidate", "b"*40), ("policy", digest("new")), ("plan", digest("other"))):
                with self.subTest(field=field), self.assertRaises(res.ContractError):
                    decide({**scope, field: value})
            with self.assertRaises(res.ContractError):
                decide(envelope={**package, "plan": {}})
            with self.assertRaises(res.ContractError):
                decide(envelope={**package, "attestation": e.sign(self.statement, self.key)})
            with patch.object(e, "publish", side_effect=OSError("full")), self.assertRaises(OSError):
                decide()
        for clock in (993, 1085):
            with patch("time.time", return_value=clock), self.assertRaises(res.ContractError):
                decide()
        self.assertFalse(path.exists())
        def attempt(_):
            try:
                return decide()
            except FileExistsError:
                return None
        with patch("time.time", return_value=1000), ThreadPoolExecutor(max_workers=4) as pool:
            results = list(filter(None, pool.map(attempt, range(6))))
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["accepted"] and results[0]["consumed"])
        record = e.load(path)
        self.assertEqual(digest(record["package"]), results[0]["evidence_sha256"])
        self.assertEqual({**record["decision"], "consumed": True}, results[0])

    def test_release_requires_committed_inputs_and_records_negative_verdict(self):
        from unittest.mock import patch
        from aet import verification_gate as gate
        with patch("time.time", return_value=995):
            for case in ("modified", "untracked", "different", "failed", "blocked", "late"):
                planned = copy.deepcopy(self.plan)
                if case in ("modified", "untracked"):
                    planned["working_inputs"]["src/main.py"] = case
                scope = gate.binding(self.rules, "b"*40 if case == "different" else "a"*40, digest(planned))
                ticket = gate.issue(self.directory, scope)
                nonce = ticket["challenge"]
                statement = copy.deepcopy(self.statement)
                statement.update(plan=digest(planned), challenge=nonce, finished=995, run_elapsed_ms=100)
                if case == "late":
                    statement["started"] = 994
                if case == "failed":
                    statement["checks"][0]["stdout_sha256"] = digest("wrong")
                    statement["verdict"] = "failed"
                if case == "blocked":
                    statement["checks"][0]["process"]["closed"] = False
                    statement["verdict"] = "blocked"
                package = dict(plan=planned, attestation=e.sign(statement, self.key))
                args = (self.directory, scope, self.rules, nonce, package, self.allowed)
                if case in ("failed", "blocked"):
                    result = gate.decide(*args)
                    self.assertTrue(result["consumed"])
                    self.assertFalse(result["accepted"])
                    self.assertEqual(result["verdict"], case)
                    with self.assertRaises(FileExistsError):
                        gate.decide(*args)
                else:
                    with self.subTest(case=case), self.assertRaises(res.ContractError):
                        gate.decide(*args)
                    self.assertFalse((self.directory / (nonce + ".json")).exists())

    def test_sequential_receipts_fit_observed_window(self):
        statement = copy.deepcopy(self.statement)
        # Each fits a four-second window in isolation, their sum cannot.
        for rec in statement["receipts"]:
            rec["elapsed_ms"] = 3000
        with self.assertRaises(res.ContractError):
            self.check(e.sign(statement, self.key))
        statement["receipts"][0]["elapsed_ms"] = 1000
        self.assertTrue(self.check(e.sign(statement, self.key))["accepted"])

    def test_elapsed_budget_is_independent_of_freshness(self):
        st = dict(self.statement, started=925, finished=999, run_elapsed_ms=74000)
        with self.assertRaises(res.ContractError):
            self.check(e.sign(st, self.key))
        self.assertFalse(self.check(e.sign(dict(st, verdict="blocked"), self.key))["accepted"])

    def test_probe_sequence_stops_after_cancellation_or_run_deadline(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        rules = copy.deepcopy(self.rules)
        rules["checks"].append(dict(rules["checks"][0], id="second"))
        plan = dict(self.plan, policy=digest(rules), suite=digest(rules["checks"]))
        lock = plan["environment"]
        def record(letter, outcome="completed"):
            return dict(name="aet-" + letter*32, state="closed", cleanup_confirmed=True,
                        outcome=outcome, exit_code=0 if outcome=="completed" else None,
                        duration_seconds=0, snapshot=plan["snapshot"], grant_sha256=plan["grant"],
                        backend={"image": lock["images"][0]["image"], "runtime": "runsc", "runtime_sha256": digest("runsc")})
        provision = dict(record("a"), grant_sha256=lock["grant_sha256"], environment_lock_sha256=lock["lock_sha256"])
        for case in ("cancelled", "deadline"):
            with self.subTest(case=case):
                clock = SimpleNamespace(monotonic=lambda: clock.now, time=lambda: 1000 + clock.now, now=0)
                def probe(*args, **kwargs):
                    if case == "deadline":
                        clock.now = 60
                    kwargs["stream_sink"]("stdout", b"42\n")
                    return record("b" if execute.call_count == 1 else "c",
                                  "cancelled" if case == "cancelled" else "completed")
                with patch.object(v, "time", clock), patch.object(v.environment, "run", return_value={
                        "workload": provision, "identity_observed": True}) as env, patch.object(
                        v.sandbox, "execute", side_effect=probe) as execute:
                    result = v.execute(None, None, None, rules, plan, self.nonce)
                self.assertEqual(execute.call_count, 1)
                self.assertEqual(result["verdict"], "blocked")
                self.assertEqual(len(result["receipts"]), 2)
                if case == "cancelled":
                    extra = copy.deepcopy(result)
                    extra["checks"].append(dict(result["checks"][0], definition=digest(rules["checks"][1])))
                    extra["receipts"].append(dict(result["receipts"][-1], run="aet-"+"c"*32))
                    with self.assertRaisesRegex(res.ContractError, "after cancellation"):
                        e.evaluate(extra, rules, plan)
                self.assertEqual(env.call_args.kwargs["run_deadline"], 60)
                self.assertEqual(execute.call_args.kwargs["run_deadline"], 60)
