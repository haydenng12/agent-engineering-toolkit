"""Portable, fail-closed verification runner. Python >= 3.10."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

MANAGERS = {"npm", "pnpm", "yarn"}

def validate(config, root):
    if not isinstance(config, dict) or config.get("version", 1) != 1:
        raise ValueError("Expected configuration version 1")
    if set(config) - {"version", "checks", "setup", "projects", "warnings"}:
        raise ValueError("Unknown configuration field")
    checks = config.get("checks")
    setup = config.get("setup", [])
    if not isinstance(checks, list) or not checks or not isinstance(setup, list):
        raise ValueError("Configure at least one check and a list of setup steps")
    names = set()
    for c in setup + checks:
        if not isinstance(c, dict) or set(c) - {"name", "argv", "cwd", "quick", "timeout"}:
            raise ValueError("Invalid check fields")
        name = c.get("name")
        if not isinstance(name, str) or not name.strip() or name in names:
            raise ValueError("Check names must be nonempty and unique")
        names.add(name)
        argv = c.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\0" not in a for a in argv):
            raise ValueError(f"{name}: argv must be a nonempty list of strings")
        timeout = c.get("timeout", 300)
        if type(timeout) not in (int, float) or not 0 < timeout <= 3600:
            raise ValueError(f"{name}: timeout must be between 0 and 3600 seconds")
        if type(c.get("quick", False)) is not bool:
            raise ValueError(f"{name}: quick must be boolean")
        cwd = c.get("cwd", ".")
        if not isinstance(cwd, str) or Path(cwd).is_absolute() or not (root / cwd).resolve().is_relative_to(root):
            raise ValueError(f"{name}: cwd escapes project")
    return checks, setup

def resolve_argv(argv):
    tool, *args = argv
    if tool == "@python":
        return [sys.executable, *args]
    exe = shutil.which(tool)
    if not exe:
        raise FileNotFoundError(f"Executable not found: {tool}")
    if os.name != "nt" or Path(exe).suffix.lower() not in {".cmd", ".bat"}:
        return [exe, *args]
    # Do not interpolate repository-controlled strings into cmd.exe. Resolve
    # supported Node package managers to their JavaScript entry points instead.
    if tool not in MANAGERS:
        raise ValueError(f"Unsupported Windows batch wrapper: {tool}")
    node = shutil.which("node")
    if not node:
        raise FileNotFoundError("node")
    roots = [Path(exe).parent, Path(node).parent]
    relative = {
        "npm": ["node_modules/npm/bin/npm-cli.js"],
        "pnpm": ["node_modules/pnpm/bin/pnpm.cjs", "node_modules/corepack/dist/pnpm.js"],
        "yarn": ["node_modules/yarn/bin/yarn.js", "node_modules/corepack/dist/yarn.js"],
    }
    for parent in roots:
        for candidate in relative[tool]:
            script = parent / candidate
            if script.is_file():
                return [node, str(script), *args]
    raise FileNotFoundError(f"No supported JavaScript entry point for {tool}; configure a native executable or node explicitly")

def git(root, *args):
    try:
        result = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                                text=True, timeout=10, check=True)
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None

def run_check(root, check):
    start = time.monotonic()
    code = None
    error = None
    try:
        cwd = (root / check.get("cwd", ".")).resolve()
        if not cwd.is_relative_to(root) or not cwd.is_dir():
            raise ValueError("Invalid working directory")
        print(f"Running {check['name']}", flush=True)
        code = subprocess.run(resolve_argv(check["argv"]), cwd=cwd,
                              timeout=check.get("timeout", 300), check=False).returncode
        status = "passed" if code == 0 else "failed"
    except subprocess.TimeoutExpired:
        status, error = "timeout", "Check exceeded its timeout"
    except (OSError, ValueError) as exc:
        status, error = "error", str(exc)
    return {"name": check["name"], "cwd": check.get("cwd", "."),
            "status": status, "exit_code": code, "error": error,
            "seconds": round(time.monotonic() - start, 3)}

def verify(root, mode, *, setup=False, report_dir=None):
    root = Path(root).resolve()
    raw = (root / "engineering.json").read_bytes()
    config = json.loads(raw)
    checks, preparation = validate(config, root)
    selected = [c for c in checks if mode == "full" or c.get("quick", False)]
    if not selected:
        raise ValueError("No checks configured for this mode")
    if mode not in ("quick", "full"):
        raise ValueError("Unknown mode")
    dest = None
    if report_dir is not None:
        dest = (root / report_dir).resolve()
        if not dest.is_relative_to(root):
            raise ValueError("Report directory escapes project")
        dest.mkdir(parents=True, exist_ok=True)
    commit = git(root, "rev-parse", "HEAD")
    status = git(root, "status", "--porcelain")
    results = []
    if setup:
        for step in preparation:
            result = run_check(root, step)
            results.append(result)
            if result["status"] != "passed":
                break
    if any(r["status"] != "passed" for r in results):
        results.extend({"name": c["name"], "status": "blocked", "exit_code": None,
                        "error": "Setup failed"} for c in selected)
    else:
        results.extend(run_check(root, c) for c in selected)
    try:
        unchanged = (root / "engineering.json").read_bytes() == raw
    except OSError:
        unchanged = False
    if not unchanged:
        results.append({"name": "configuration-integrity", "status": "failed",
                        "exit_code": None, "error": "Configuration changed during execution"})
    failed = any(r["status"] != "passed" for r in results)
    report = {"schema": 1, "mode": mode, "setup_requested": setup,
              "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
              "commit": commit, "dirty_before": bool(status) if status is not None else None,
              "config_unchanged": unchanged,
              "commit_after": git(root, "rev-parse", "HEAD"),
              "config_sha256": hashlib.sha256(raw).hexdigest(),
              "passed": not failed, "checks": results}
    if dest is not None:
        with (dest / (uuid.uuid4().hex + ".json")).open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    print(json.dumps(report, indent=2), flush=True)
    return int(failed)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path("."))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--mode", choices=["quick", "full"], default="full")
    modes.add_argument("--quick", action="store_const", const="quick", dest="mode")
    modes.add_argument("--full", action="store_const", const="full", dest="mode")
    parser.add_argument("--list", action="store_true", help="Print selected commands without executing them")
    parser.add_argument("--setup", action="store_true", help="Run reviewed dependency setup steps first")
    parser.add_argument("--report-dir", type=Path, default=Path(".engineering/reports"))
    args = parser.parse_args()
    try:
        if args.list:
            root = args.project.resolve()
            checks, setup = validate(json.loads((root / "engineering.json").read_bytes()), root)
            selected = [c for c in checks if args.mode == "full" or c.get("quick", False)]
            if not selected:
                raise ValueError("No checks configured for this mode")
            print(json.dumps({"setup": setup if args.setup else [], "checks": selected}, indent=2))
            return 0
        return verify(args.project, args.mode, setup=args.setup, report_dir=args.report_dir)
    except (OSError, ValueError, TypeError) as exc:
        print(f"Verification configuration error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
