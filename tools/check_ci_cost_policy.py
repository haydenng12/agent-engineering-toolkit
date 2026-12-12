"""Regression check for the repository's free-only CI policy (not a billing API)."""
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
ALLOWED = {"ubuntu-latest", "windows-latest", "macos-latest"}
GUARD = "toJSON(github.event.repository.private) == 'false'"


def check():
    for path in sorted(WORKFLOWS.glob("*.yml")):
        content = path.read_text(encoding="utf-8")
        workflow = yaml.load(content, Loader=yaml.BaseLoader)
        assert workflow["permissions"] == {"contents": "read"}, path
        assert "pull_request_target" not in workflow["on"], path
        for job in workflow["jobs"].values():
            assert GUARD in job.get("if", ""), path
            assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}, path
            assert int(job["timeout-minutes"]) <= 30, path
            runner = job["runs-on"]
            if runner not in ALLOWED:
                assert runner == "$" + "{{ matrix.os }}", (path, runner)
                matrix = job["strategy"]["matrix"]
                if isinstance(matrix, dict):
                    oses = matrix["os"]
                    if isinstance(oses, str):
                        arrays = re.findall(r"'(\[[^']+\])'", oses)
                        assert arrays, (path, oses)
                        for array in arrays:
                            assert set(json.loads(array)) <= ALLOWED, path
                    else:
                        assert set(oses) <= ALLOWED, path
                else:
                    objects = re.findall(r"'(\{[^']+\})'", matrix)
                    assert objects, path
                    for raw in objects:
                        rows = json.loads(raw)["include"]
                        assert rows and all(row["os"] in ALLOWED for row in rows), path
                assert int(job["strategy"]["max-parallel"]) <= 3, path
            for step in job.get("steps", []):
                action = step.get("uses", "").split("@")[0]
                assert action not in {"actions/cache", "actions/cache/save",
                                      "actions/cache/restore", "actions/upload-artifact"}, path
                assert "cache" not in step.get("with", {}), path
                if action == "actions/checkout":
                    assert step.get("with", {}).get("persist-credentials") == "false", path
    print("Free-only CI configuration regression check passed.")


if __name__ == "__main__":
    check()
