"""Dedicated sandbox floor in addition to unchanged overall quick thresholds."""
import json
from pathlib import Path
data=json.loads(Path("coverage-sandbox.json").read_text())
expected={"sandbox.py","sandbox_apply.py","sandbox_export.py","sandbox_fetch.py","sandbox_git.py","sandbox_host.py","sandbox_policy.py","sandbox_watchdog.py","service_broker.py"}
files={Path(name).name:info["summary"] for name,info in data["files"].items()}
if not expected<=files.keys():
    raise SystemExit("Missing sandbox module coverage")
line=sum(files[n]["covered_lines"] for n in expected)/sum(files[n]["num_statements"] for n in expected)*100
branch=sum(files[n]["covered_branches"] for n in expected)/sum(files[n]["num_branches"] for n in expected)*100
print(f"Sandbox dedicated coverage: statements={line:.2f}% branches={branch:.2f}%")
# Explicit initial subsystem floor; increase as negative backend tests mature.
raise SystemExit(int(line<85 or branch<75))
