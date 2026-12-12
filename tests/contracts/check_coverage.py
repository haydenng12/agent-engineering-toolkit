"""Enforce separate statement/branch floors for the reference validator."""
import json
from pathlib import Path

data = json.loads(Path("coverage-contracts.json").read_text(encoding="utf-8"))["totals"]
line = 100 * data["covered_lines"] / data["num_statements"]
branch = 100 * data["covered_branches"] / data["num_branches"]
print(f"Contract coverage: statements={line:.2f}% branches={branch:.2f}%")
raise SystemExit(int(line < 90 or branch < 85))
