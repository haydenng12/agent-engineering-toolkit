"""Inspect a repository and propose a non-destructive verification config."""
import argparse
import json
from pathlib import Path
import sys

def detect(root):
    checks = []
    if (root / "pyproject.toml").exists() or (root / "requirements.txt").exists():
        if (root / "tests").is_dir():
            checks.append({"name": "pytest", "argv": [sys.executable, "-m", "pytest"], "quick": True})
    if (root / "package.json").exists():
        scripts = json.loads((root / "package.json").read_text(encoding="utf-8")).get("scripts", {})
        for name in ("lint", "typecheck", "test:unit", "test:integration", "build"):
            if name in scripts:
                checks.append({"name": name, "argv": ["npm", "run", name], "quick": name in ("lint", "typecheck", "test:unit")})
    return {"checks": checks}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, default=Path("."))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    root = args.project.resolve()
    if not root.is_dir():
        parser.error("Project directory does not exist")
    config = detect(root)
    print(json.dumps(config, indent=2))
    if args.apply:
        if not config["checks"]:
            parser.error("No checks detected; configure manually")
        with (root / "engineering.json").open("x", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
            f.write("\n")

if __name__ == "__main__":
    main()
