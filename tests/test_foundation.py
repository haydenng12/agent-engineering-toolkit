import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import subprocess
import tempfile
import unittest
from bootstrap import detect, install, install_skills
from verify import verify, validate

class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
    def write(self, path, contents):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(contents, encoding="utf-8")
    def config(self, checks, setup=None):
        self.write("engineering.json", json.dumps({"version": 1, "checks": checks, "setup": setup or []}))
    def check(self, name="test", code="pass", **kw):
        return {"name": name, "argv": ["@python", "-c", code], "quick": True, **kw}
    def run_verify(self, **kw):
        with contextlib.redirect_stdout(io.StringIO()):
            return verify(self.root, "full", **kw)
    def test_nested_detection(self):
        self.write("app/package.json", '{"scripts":{"lint":"example","test:integration":"example"},"devDependencies":{"typescript":"1"}}')
        self.write("app/package-lock.json", "{}")
        self.write("node_modules/ignored/package.json", '{"scripts":{"lint":"bad"}}')
        conf = detect(self.root)
        self.assertEqual([c["name"] for c in conf["checks"]], ["app:lint", "app:test:integration"])
        self.assertEqual(conf["projects"][0]["language"], "typescript")
        self.assertEqual(conf["setup"][0]["argv"], ["npm", "ci"])
    def test_python_profile(self):
        self.write("pyproject.toml", '[project]\nname="example"\n[tool.pytest.ini_options]\n')
        conf = detect(self.root)
        self.assertIn(".:pytest", [c["name"] for c in conf["checks"]])
        self.assertIn("@python", conf["checks"][0]["argv"])
    def test_failure_propagates(self):
        self.config([self.check(code="raise SystemExit(2)")])
        self.assertEqual(self.run_verify(), 1)
    def test_success_and_report(self):
        self.config([self.check()])
        self.assertEqual(self.run_verify(report_dir=Path("reports")), 0)
        report = json.loads(next((self.root / "reports").glob("*.json")).read_text())
        self.assertTrue(report["passed"])
        self.assertEqual(report["checks"][0]["exit_code"], 0)
        self.assertEqual(len(report["config_sha256"]), 64)
    def test_empty_fails(self):
        self.config([])
        with self.assertRaises(ValueError):
            self.run_verify()
    def test_cwd_escape_fails(self):
        self.config([self.check(cwd="..")])
        with self.assertRaises(ValueError):
            self.run_verify()
    def test_duplicate_names_fail(self):
        self.config([self.check(), self.check()])
        with self.assertRaises(ValueError):
            self.run_verify()
    def test_quick_excludes_slow(self):
        self.config([self.check(), {"name":"slow","argv":["@python","-c","raise SystemExit(1)"],"quick":False}])
        self.assertEqual(verify(self.root, "quick"), 0)
        self.assertEqual(self.run_verify(), 1)
    def test_missing_executable_fails(self):
        self.config([{"name":"missing","argv":["aet-no-such-tool-18932"]}])
        self.assertEqual(self.run_verify(), 1)
    def test_timeout_fails(self):
        self.config([self.check(code="import time; time.sleep(5)", timeout=.1)])
        self.assertEqual(self.run_verify(), 1)
    def test_setup_failure_blocks_checks(self):
        self.config([self.check(code="open('ran','w').close()")],
                    [self.check("setup", "raise SystemExit(1)")])
        self.assertEqual(self.run_verify(setup=True), 1)
        self.assertFalse((self.root / "ran").exists())
    def test_preserve_existing_files(self):
        self.write("AGENTS.md", "my rules")
        self.write("engineering.json", "existing")
        config = {"checks":[self.check()]}
        install(self.root, config, ci=True)
        install(self.root, config, ci=True)
        self.assertEqual((self.root / "AGENTS.md").read_text(), "my rules")
        self.assertEqual((self.root / "engineering.json").read_text(), "existing")
        self.assertTrue((self.root / ".engineering/verify.py").is_file())
    def test_skills_install(self):
        target = self.root / "skills"
        install_skills(target)
        self.assertEqual(len(list(target.glob("*/SKILL.md"))), 5)
        install_skills(target)
    @unittest.skipUnless(shutil.which("npm"), "npm is unavailable")
    def test_real_npm_command(self):
        self.write("package.json", json.dumps({"scripts": {"lint": "node --version"}}))
        conf = detect(self.root)
        self.write("engineering.json", json.dumps(conf))
        self.assertEqual(self.run_verify(), 0)

    def test_report_escape_fails_before_command(self):
        self.config([self.check(code="open('ran','w').close()")])
        with self.assertRaises(ValueError):
            self.run_verify(report_dir=Path(".."))
        self.assertFalse((self.root / "ran").exists())

    def test_config_mutation_fails(self):
        self.config([self.check(code="open('engineering.json','w').write('{}')")])
        self.assertEqual(self.run_verify(), 1)

    def test_workspace_manager_inheritance(self):
        self.write("package.json", '{"packageManager":"pnpm@9.0.0"}')
        self.write("pnpm-lock.yaml", "lockfileVersion: 9")
        self.write("packages/app/package.json", '{"scripts":{"lint":"example"}}')
        config = detect(self.root)
        self.assertEqual(config["checks"][0]["argv"], ["pnpm", "run", "lint"])
        self.assertEqual(len(config["setup"]), 1)

    def test_invalid_timeout_and_quick(self):
        for field, value in (("timeout", 0), ("quick", "yes")):
            with self.subTest(field=field):
                check = self.check()
                check[field] = value
                self.config([check])
                with self.assertRaises(ValueError):
                    self.run_verify()

    def test_installed_runner_end_to_end(self):
        install(self.root, {"checks":[self.check()]}, ci=True)
        runner = self.root / ".engineering" / "verify.py"
        plan = subprocess.run([sys.executable, str(runner), "--list"], cwd=self.root,
                              capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(plan.stdout)["checks"][0]["name"], "test")
        self.assertFalse((self.root / ".engineering" / "reports").exists())
        subprocess.run([sys.executable, str(runner), "--full"], cwd=self.root,
                       capture_output=True, check=True)
        self.assertEqual(len(list((self.root / ".engineering/reports").glob("*.json"))), 1)

    def test_dry_run_no_mutation(self):
        self.write("package.json", '{"scripts":{"lint":"example"}}')
        bootstrap = Path(__file__).resolve().parents[1] / "bootstrap.py"
        before = sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*"))
        subprocess.run([sys.executable, str(bootstrap), "--project", str(self.root)],
                       capture_output=True, check=True)
        self.assertEqual(before, sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*")))
