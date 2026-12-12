"""Run explicitly configured project checks; Python 3.10+."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

def verify(root, mode):
    config = json.loads((root / "engineering.json").read_text(encoding="utf-8"))
    checks = config["checks"]
    selected = [c for c in checks if mode == "full" or c.get("quick", False)]
    if not selected:
        raise ValueError("No checks configured for this mode")
    results = []
    for check in selected:
        start = time.monotonic()
        argv = check["argv"]
        cwd = (root / check.get("cwd", ".")).resolve()
        if not cwd.is_relative_to(root):
            raise ValueError("Check cwd escapes project")
        try:
            executable = shutil.which(argv[0])
            if not executable:
                raise FileNotFoundError(argv[0])
            if os.name == "nt" and Path(executable).suffix.lower() in {".cmd", ".bat"}:
                raise ValueError("Use a native executable or node with a JS entry point on Windows")
            code = subprocess.run([executable, *argv[1:]], cwd=cwd,
                                  timeout=check.get("timeout", 300), check=False).returncode
            status = "passed" if code == 0 else "failed"
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            print(f"{check['name']}: {exc}")
            code, status = None, "error"
        results.append({"name": check["name"], "argv": argv, "status": status,
                        "exit_code": code, "seconds": round(time.monotonic()-start, 3)})
    report = {"mode": mode, "checks": results}
    print(json.dumps(report, indent=2))
    return int(any(r["status"] != "passed" for r in results))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, default=Path("."))
    parser.add_argument("--mode", choices=["quick", "full"], default="full")
    args = parser.parse_args()
    raise SystemExit(verify(args.project.resolve(), args.mode))
