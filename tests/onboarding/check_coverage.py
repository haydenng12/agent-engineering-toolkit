import json
from pathlib import Path
t=json.loads(Path("coverage-onboarding.json").read_text(encoding="utf-8"))["totals"]
line=100*t["covered_lines"]/t["num_statements"]
branch=100*t["covered_branches"]/t["num_branches"]
print(f"Onboarding coverage: statements={line:.2f}% branches={branch:.2f}%")
raise SystemExit(int(line<90 or branch<85))
