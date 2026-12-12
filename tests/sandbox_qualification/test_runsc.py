"""Explicit qualification, not part of ordinary runc CI."""
import dataclasses
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"sandbox_real"))
from test_docker import DockerTests as Fixture
from aet import sandbox as sb
from aet.harness import Role

class RunscQualification(Fixture):
    def setUp(self):
        super().setUp()
        self.grant=dataclasses.replace(self.grant,runtime="runsc",memory_mib=512,pids=128)
        self.data.update(memory_mib=512,pids=128)
        self.data["runtime"]="runsc"

    def test_runtime_identity_and_isolation(self):
        code="""import os,socket
from pathlib import Path
assert os.getuid()==65532
assert set(n for _,n in socket.if_nameindex())=={"lo"}
assert not Path("/var/run/docker.sock").exists()
assert not Path("/workspace/.env").exists()
assert Path("/workspace/app/src/main.py").read_text()=="VALUE=42\\n"
try: Path("/workspace/app/src/main.py").write_text("bad")
except OSError: pass
else: raise AssertionError("readonly denied")
"""
        result=self.run_code(code,role=Role.REVIEWER)
        self.assertEqual(result["outcome"],"completed")
        self.assertEqual(result["backend"]["runtime"],"runsc")

# Run only explicitly selected smoke contract; the full runc assumptions
# (e.g. guest cgroup file view) do not automatically transfer to gVisor.
def load_tests(loader,tests,pattern):
    return unittest.TestSuite(RunscQualification(n) for n in (
        "test_runtime_identity_and_isolation","test_writable_overlay_is_ephemeral",
        "test_cancellation_and_duplex","test_exit_timeout_and_log_cap"))
