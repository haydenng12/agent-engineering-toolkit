import json
from pathlib import Path
import sys
import tempfile
import unittest
from bootstrap import detect
from verify import verify

class FoundationTests(unittest.TestCase):
    def test_detect_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "package.json").write_text(json.dumps({"scripts": {"lint": "example"}}))
            self.assertEqual(detect(root)["checks"][0]["name"], "lint")

    def test_failure_propagates(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "engineering.json").write_text(json.dumps({"checks": [
                {"name": "fail", "argv": [sys.executable, "-c", "raise SystemExit(2)"], "quick": True}
            ]}))
            self.assertEqual(verify(root, "quick"), 1)

    def test_empty_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "engineering.json").write_text('{"checks":[]}')
            with self.assertRaises(ValueError):
                verify(root, "full")
