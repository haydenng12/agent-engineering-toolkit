"""Two independent no-cache builds of a small locked overlay, then exact replay."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from aet import toolchain as t,project

class RealToolchain(unittest.TestCase):
    def test_rebuild_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp).resolve();root=parent/"project";root.mkdir()
            assets=parent/"assets";assets.mkdir();(assets/"marker").write_bytes(b"locked toolchain asset\n")
            recipe=parent/"recipe.json"
            recipe.write_text(json.dumps({"version":1,"base":os.environ["AET_TOOLCHAIN_BASE_REF"],
               "base_id":os.environ["AET_TOOLCHAIN_BASE_ID"],"epoch":1700000000,
               "assets":[{"source":"marker","destination":"fixture/marker","sha256":"sha256:"+project.digest(b"locked toolchain asset\n"),"executable":False}]}))
            state=parent/"state"
            digest=t.plan(root,recipe,assets)["plan_sha256"]
            first=t.build(root,state,recipe,assets,parent/"first.tar",digest)
            second=t.build(root,state,recipe,assets,parent/"second.tar",digest)
            print("Toolchain rebuild",json.dumps({"first":first,"second":second}),flush=True)
            self.assertEqual(first["config_sha256"],second["config_sha256"])
            self.assertEqual(first["archive_sha256"],second["archive_sha256"])
            lock=parent/"lock.json";lock.write_text(json.dumps(first))
            self.assertTrue(t.restore(root,state,parent/"first.tar",lock)["restored"])
