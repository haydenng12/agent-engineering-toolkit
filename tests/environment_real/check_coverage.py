import json
from pathlib import Path
data=json.loads(Path("coverage-environment.json").read_text())
names={Path(p).name for p in data["files"]}
if names!={"environment.py","environment_sidecars.py","environment_compose.py","environment_mock.py","environment_registry.py","environment_contract.py","environment_backend.py"}:
    raise SystemExit("Missing environment controller coverage")
t=data["totals"]
lines=100*t["covered_lines"]/t["num_statements"]
branches=100*t["covered_branches"]/t["num_branches"]
print(f"Environment controller coverage: statements={lines:.2f}% branches={branches:.2f}%")
raise SystemExit(int(lines<90 or branches<85))
