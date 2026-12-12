"""Check that committed locks exactly reflect collected wheel records."""
import json
from pathlib import Path
import re
import unittest

ROOT=Path(__file__).resolve().parents[2]


class WheelLockTests(unittest.TestCase):
    def test_pins_and_hashes(self):
        provenance=json.loads((ROOT/"docs/compatibility/wheel-lock-provenance.json").read_text())
        self.assertEqual(len(provenance["jobs"]),12)
        wheel_map={w["filename"]:w for w in provenance["wheels"]}
        self.assertEqual(len(wheel_map),len(provenance["wheels"]))
        for job in provenance["jobs"]:
            self.assertEqual(len(job["wheels"]),12)
            self.assertTrue(set(job["wheels"])<=wheel_map.keys())
        for kind in ("runtime","build"):
            pins={n.lower():v for n,v in (line.split("==") for line in
                  (ROOT/f"requirements-{kind}.txt").read_text().splitlines()
                  if line and not line.startswith("#"))}
            lock=(ROOT/f"requirements-{kind}.lock").read_text().replace("\\\n","")
            seen={}
            for line in lock.splitlines():
                if not line or line.startswith("#"):
                    continue
                name,version=line.split()[0].lower().split("==")
                self.assertNotIn(name,seen)
                seen[name]=version
                hashes=set(re.findall(r"--hash=sha256:([a-f0-9]{64})",line))
                expected={w["sha256"] for w in wheel_map.values() if w["name"]==name and w["version"]==version}
                self.assertTrue(expected)
                self.assertEqual(hashes,expected)
            self.assertEqual(seen,pins)
