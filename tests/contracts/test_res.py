import copy
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from contracts import res

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures/res-v1"


class Contracts(unittest.TestCase):
    def setUp(self):
        self.complete = res.load_bundle(FIXTURES / "service-project")
        self.incomplete = res.load_bundle(FIXTURES / "incomplete")

    def assert_invalid(self, bundle, message=None):
        with self.assertRaisesRegex(res.ContractError, message or "."):
            res.validate(bundle)

    def field(self, domain, name, bundle=None):
        return (self.complete if bundle is None else bundle)[domain][name]

    def test_schema_validates_against_metaschema(self):
        Draft202012Validator.check_schema(res.SCHEMA)

    def test_complete_and_incomplete_valid(self):
        self.assertEqual(res.validate(self.complete), self.complete)
        self.assertEqual(res.validate(self.incomplete), self.incomplete)

    def test_yaml_mapping(self):
        self.assertEqual(res.parse_yaml(b'example: [1, "two", null]\n'), {"example":[1,"two",None]})

    def test_parser_rejects_unsafe_or_ambiguous_input(self):
        bad = [b"a: 1\na: 2", b"x: {a: 1, a: 2}", b"1: x", b"x: &a [1]\ny: *a",
               b"x: !!python/object:bad {}", b"%YAML 1.1\n---\na: 1", b"x: 2020-01-01",
               b"x: .nan", b"\xff", b"x: [", b"---\nx: 1\n---\nx: 2",
               b"x: " + b"["*33 + b"1" + b"]"*33, b"x"* (res.MAX_BYTES+1),
               b"[" + b"1," * 26000 + b"]"]
        for raw in bad:
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(res.ContractError):
                    res.parse_yaml(raw)

    def test_missing_domain_and_unsupported_version(self):
        del self.complete["review"]
        self.assert_invalid(self.complete)
        self.incomplete["project"]["schema_version"] = 2
        self.assert_invalid(self.incomplete)

    def test_unknown_fields_and_required_fields(self):
        self.complete["project"]["extra"] = 1
        self.assert_invalid(self.complete)
        del self.incomplete["policy"]["network"]
        self.assert_invalid(self.incomplete)

    def test_inconsistent_status(self):
        for domain, key, change in [
            ("project","identity",{"value":None}),
            ("project","identity",{"source":None}),
            ("project","identity",{"status":"guessed"}),
            ("project","identity",{"status":"unknown"}),
            ("project","identity",{"status":"inferred"}),
            ("project","deployment",{"reason":None}),
            ("policy","sandbox",{"value":"unrestricted-host"}),
            ("policy","production_access",{"value":"allowed"}),
            ("review","fresh_session",{"value":False}),
        ]:
            with self.subTest(domain=domain,key=key,change=change):
                bundle = copy.deepcopy(self.complete)
                bundle[domain][key].update(change)
                self.assert_invalid(bundle)

    def test_unknown_requires_reason(self):
        self.incomplete["project"]["identity"]["reason"] = None
        self.assert_invalid(self.incomplete)

    def test_inferred_and_stale_preserve_values(self):
        record = self.field("project","identity")
        for status in ("inferred", "stale"):
            record.update(status=status, reason="Needs confirmation")
            res.validate(self.complete)
            self.assertIn("project.identity: "+status, res.readiness(self.complete,"verify")["blockers"])

    def test_path_rules(self):
        for invalid in ("../escape", "/absolute", "C:/absolute", "a\\b", "a//b", "a/./b",
                        "a/CON.txt", "a/trailing.", "a/what?"):
            with self.subTest(invalid=invalid):
                bundle = copy.deepcopy(self.complete)
                bundle["architecture"]["components"]["value"][0]["path"] = invalid
                self.assert_invalid(bundle)
        res.portable_path(".")
        res.portable_path("src/my app")

    def test_path_validation_all_locations(self):
        for domain, field, update in [
            ("project","requirements",["a//b"]),
            ("architecture","decisions",["a//b"]),
            ("policy","protected_paths",["a//b"]),
            ("policy","writable_paths",["a//b"]),
        ]:
            b = copy.deepcopy(self.complete)
            b[domain][field]["value"] = update
            self.assert_invalid(b, "Non-portable")
        b = copy.deepcopy(self.complete)
        b["project"]["deployment"] = {"status":"confirmed","value":{"target":"test","runbook":"a//b"},"source":"owner","reason":None}
        self.assert_invalid(b,"Non-portable")
        b = copy.deepcopy(self.complete)
        b["environment"]["runtimes"]["value"][0]["package_manager"]["lockfile"] = "a//b"
        self.assert_invalid(b,"Non-portable")
        b = copy.deepcopy(self.complete)
        b["environment"]["services"]["value"][0]["config"] = "a//b"
        self.assert_invalid(b,"Non-portable")
        b = copy.deepcopy(self.complete)
        b["environment"]["services"]["value"][0]["readiness"] = {"argv":["check"],"cwd":"a//b","timeout_seconds":1}
        self.assert_invalid(b,"Non-portable")
        b = copy.deepcopy(self.complete)
        b["environment"]["seed"]["value"] = [{"argv":["bad\0arg"],"cwd":".","timeout_seconds":1}]
        self.assert_invalid(b,"NUL")

    def test_duplicate_identifiers(self):
        for domain, name in [("architecture","components"), ("environment","runtimes"),
                             ("environment","services"), ("verification","checks")]:
            b = copy.deepcopy(self.complete)
            values = b[domain][name]["value"]
            values.append(copy.deepcopy(values[0]))
            self.assert_invalid(b,"Duplicate")

    def test_architecture_references(self):
        for target in ("web","missing"):
            b = copy.deepcopy(self.complete)
            b["architecture"]["allowed_dependencies"]["value"][0]["to"] = target
            self.assert_invalid(b,"architectural")

    def test_check_references(self):
        for key, val in [("component","missing"),("runtime_ids",["missing"]),("service_ids",["missing"])]:
            b = copy.deepcopy(self.complete)
            b["verification"]["checks"]["value"][0][key] = val
            self.assert_invalid(b,"unknown")
        self.complete["verification"]["checks"]["value"][0]["service_ids"] = ["postgres"]
        self.assert_invalid(self.complete,"Quick")

    def test_service_references_and_cycles(self):
        for key,value in [("depends_on",["missing"]),("secret_refs",["missing"]),("depends_on",["postgres"])]:
            b = copy.deepcopy(self.complete)
            b["environment"]["services"]["value"][0][key] = value
            self.assert_invalid(b,"unknown|cycle")
        services = self.complete["environment"]["services"]["value"]
        extra = copy.deepcopy(services[0])
        extra.update(id="cache",adapter="redis",depends_on=["postgres"],bindings=[])
        services.append(extra)
        res.validate(self.complete)
        services[0]["depends_on"] = ["cache"]
        self.assert_invalid(self.complete,"cycle")

    def test_external_service_lifecycle(self):
        service = self.field("environment","services")["value"][0]
        service["adapter"] = "external-test"
        self.assert_invalid(self.complete,"External-test")
        service["lifecycle"] = "external-test"
        with self.assertRaisesRegex(res.ContractError,"configuration"):
            res.validate(self.complete)
        service["config"] = "test-services.yaml"
        res.validate(self.complete)
        service["adapter"] = "postgres"
        self.assert_invalid(self.complete,"per-run")

    def test_budget_order_and_required_full(self):
        self.field("policy","budgets")["value"]["run_seconds"] = 1
        self.assert_invalid(self.complete,"budget")
        self.field("policy","budgets")["value"]["run_seconds"] = 1800
        self.field("verification","checks")["value"][0]["profiles"] = ["quick"]
        self.assert_invalid(self.complete)

    def test_readiness_never_authorizes(self):
        for operation in ("docs","verify","services","review","release"):
            a = res.readiness(self.incomplete,operation)
            b = res.readiness(self.complete,operation)
            self.assertFalse(a["authorized"])
            self.assertFalse(b["authorized"])
            self.assertEqual(a["ready_for_planning"], operation=="docs")
            self.assertEqual(b["ready_for_planning"], operation in {"docs","verify","services"})
        with self.assertRaises(res.ContractError):
            res.readiness(self.complete,"unknown-operation")

    def test_services_readiness_does_not_need_checks(self):
        self.complete["verification"] = self.incomplete["verification"]
        self.assertTrue(res.readiness(self.complete,"services")["ready_for_planning"])
        self.assertFalse(res.readiness(self.complete,"verify")["ready_for_planning"])

    def test_policy_blockers(self):
        self.field("policy","writable_paths")["value"] = ["."]
        self.field("policy","protected_paths")["value"] = [".engineering"]
        self.field("verification","checks")["value"][0]["profiles"] = ["full"]
        self.field("environment","runtimes")["value"][0]["package_manager"] = None
        blockers = res.readiness(self.complete,"verify")["blockers"]
        self.assertTrue(any("overlaps" in x for x in blockers))
        self.assertTrue(any("AGENTS.md" in x for x in blockers))
        self.assertTrue(any("quick profile" in x for x in blockers))
        self.assertTrue(any("package manager" in x for x in blockers))

    def test_release_planning_can_be_ready_without_authority(self):
        for domain, key, value in [
            ("project","deployment",{"target":"staging","runbook":"docs/runbook.md"}),
            ("verification","protected_suite",{"reference":"external-suite","digest":"sha256:"+"0"*64}),
            ("policy","signing_identity","external-signer"),
        ]:
            self.field(domain,key).update(status="confirmed",value=value,source="example",reason=None)
        r = res.readiness(self.complete,"release")
        self.assertTrue(r["ready_for_planning"])
        self.assertFalse(r["authorized"])

    def test_readme_deterministic_and_preserving(self):
        section = res.render_readme(self.incomplete)
        self.assertEqual(section, res.render_readme(copy.deepcopy(self.incomplete)))
        self.assertIn('"status": "unknown"',section)
        self.assertIn("policy.sandbox: unknown",section)
        before = "# My project\nKeep my documentation."
        merged = res.merge_readme(before,self.incomplete)
        self.assertTrue(merged.startswith(before))
        self.assertEqual(merged,res.merge_readme(merged,self.incomplete))
        suffix = "\nUnmanaged footer\n"
        changed = res.merge_readme(merged+suffix,self.complete)
        self.assertTrue(changed.startswith(before))
        self.assertTrue(changed.endswith(suffix))
        self.assertTrue(res.merge_readme("",self.incomplete).startswith(res.BEGIN))
        self.assertTrue(res.merge_readme("# Header\n",self.incomplete).startswith("# Header\n\n"))

    def test_readme_marker_injection_and_invalid_markers(self):
        self.field("project","identity")["value"]["description"] = res.END + " \x60 <script>"
        text = res.render_readme(self.complete)
        self.assertEqual(text.count(res.END),1)
        self.assertNotIn("<script>",text)
        for malformed in [res.BEGIN,res.END,res.BEGIN+res.BEGIN+"\n"+res.END,
                          res.END+"\n"+res.BEGIN,"prefix"+res.BEGIN+"\n"+res.END,
                          res.BEGIN+"bad\n"+res.END,res.BEGIN+"\n"+res.END+"bad"]:
            with self.subTest(malformed=malformed):
                with self.assertRaises(res.ContractError):
                    res.merge_readme(malformed,self.incomplete)

    def test_load_missing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(res.ContractError):
                res.load_bundle(Path(directory))

    def test_legacy_migration_is_non_executable_and_lossless(self):
        old = {"checks":[{"name":"test","argv":["python","-m","pytest"],"quick":True},
                         {"name":"slow","argv":["test"],"timeout":12}],
               "setup":[{"name":"setup","argv":["install"]}],"projects":[{"custom":"keep"}],
               "warnings":["keep"],"unrecognized":{"keep":True}}
        raw = json.dumps(old).encode()
        p = res.migrate_legacy(raw)
        self.assertEqual(p["legacy"],old)
        self.assertEqual(p["legacy_sha256"],res.hashlib.sha256(raw).hexdigest())
        self.assertEqual(p["bundle"]["verification"]["checks"]["status"],"inferred")
        self.assertEqual(p["bundle"]["verification"]["checks"]["value"][1]["command"]["timeout_seconds"],12)
        self.assertFalse(res.readiness(p["bundle"],"verify")["ready_for_planning"])
        self.assertEqual(res.migrate_legacy(b'{"checks":[]}')["bundle"]["verification"]["checks"]["status"],"unknown")

    def test_invalid_legacy_input(self):
        for raw in (b'{}',b'null',b'{"version":2,"checks":[]}',b'{"checks":[1]}',
                    b'{"checks":[{}]}',b'{"checks":[],"setup":1}',b'{"checks":[],"checks":[]}',
                    b'{"checks":[],"x":NaN}',b'{"version":true,"checks":[]}',b'{"checks":[{"argv":["test"],"quick":1}]}', b'x'* (res.MAX_BYTES+1)):
            with self.subTest(raw=raw[:30]):
                with self.assertRaises(res.ContractError):
                    res.migrate_legacy(raw)

    def test_reference_cli(self):
        cases = [(["validate","--project",str(FIXTURES/"incomplete")],0),
                 (["readiness","--project",str(FIXTURES/"incomplete")],1),
                 (["readiness","--project",str(FIXTURES/"service-project")],0),
                 (["readme","--project",str(FIXTURES/"incomplete")],0),
                 (["validate","--project",str(FIXTURES/"missing")],2)]
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"engineering.json").write_text('{"checks":[]}',encoding="utf-8")
            cases.append((["migrate-legacy","--project",tmp],0))
            for args,expected in cases:
                with self.subTest(args=args), patch("sys.argv",["res"]+args), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(res.main(),expected)
            self.assertEqual(sorted(p.name for p in root.iterdir()),["engineering.json"])

    def test_shared_record_strictness(self):
        for domain in res.DOMAINS:
            for key in self.incomplete[domain]:
                if key == "schema_version":
                    continue
                b = copy.deepcopy(self.incomplete)
                b[domain][key]["reason"] = "   "
                self.assert_invalid(b)
        self.field("architecture","components")["value"][0]["id"] = "web\n"
        self.assert_invalid(self.complete)

    def test_service_binding_conflict_and_invalid_name(self):
        service = self.field("environment","services")["value"][0]
        service["bindings"].append({"output":"other","environment_variable":"DATABASE_URL"})
        self.assert_invalid(self.complete,"Duplicate service")
        service["bindings"][1]["environment_variable"] = "BAD-NAME"
        self.assert_invalid(self.complete)
        service["bindings"][1]["environment_variable"] = "OTHER"
        res.validate(self.complete)
        service["adapter"] = "compose"
        self.assert_invalid(self.complete,"configuration")
        service["config"] = "compose.test.yaml"
        res.validate(self.complete)

    def test_command_deadline_never_exceeds_policy_cap(self):
        self.field("verification","checks")["value"][0]["command"]["timeout_seconds"] = 301
        self.assert_invalid(self.complete,"timeout")
        self.field("verification","checks")["value"][0]["command"]["timeout_seconds"] = 300
        self.field("environment","services")["value"][0]["readiness"] = {"argv":["test"],"cwd":".","timeout_seconds":301}
        self.assert_invalid(self.complete,"timeout")

    def test_control_characters_and_whitespace(self):
        with self.assertRaises(res.ContractError):
            res.portable_path("a"+chr(127))
        with self.assertRaises(res.ContractError):
            res.portable_path("a\n")
        self.field("project","identity")["value"]["description"] = "   "
        self.assert_invalid(self.complete)

    def test_golden_readme_fixture(self):
        fixture = FIXTURES / "incomplete" / "README.md"
        original = "# Incomplete project\n\nThis fixture deliberately leaves every engineering fact unconfirmed.\n"
        expected = fixture.read_text(encoding="utf-8")
        self.assertEqual(res.merge_readme(original,self.incomplete), expected)
        self.assertEqual(res.merge_readme(expected,self.incomplete), expected)

    def test_approval_modes_are_requests_not_authorization(self):
        for mode in ("supervised", "selective", "autonomous"):
            with self.subTest(mode=mode):
                b = copy.deepcopy(self.complete)
                b["review"]["approval_mode"]["value"] = mode
                res.validate(b)
                self.assertFalse(res.readiness(b, "release")["authorized"])
                self.assertFalse(res.readiness(b, "release")["ready_for_planning"])
        for invalid in (True, False, "unrestricted", ""):
            b = copy.deepcopy(self.complete)
            b["review"]["approval_mode"]["value"] = invalid
            self.assert_invalid(b)
        b = copy.deepcopy(self.complete)
        b["review"]["approval_mode"] = copy.deepcopy(self.incomplete["review"]["approval_mode"])
        self.assertIn("review.approval_mode: unknown", res.readiness(b, "release")["blockers"])
        b["review"]["approval_mode"]["value"] = "autonomous"
        self.assert_invalid(b)
        b = copy.deepcopy(self.complete)
        b["review"]["approval_mode"]["value"] = "autonomous"
        b["review"]["fresh_session"]["value"] = False
        self.assert_invalid(b)
