"""Discover checks and install a reviewable, non-destructive project scaffold."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
from verify import validate

HOME = Path(__file__).resolve().parent
SKIP = {".git", ".engineering", ".venv", "venv", "node_modules", "dist", "build",
        "coverage", "__pycache__", "vendor", ".next", "site-packages"}
MARKERS = {"pyproject.toml", "requirements.txt", "setup.py", "setup.cfg", "package.json"}

def profile(name):
    return json.loads((HOME / "profiles" / f"{name}.json").read_text(encoding="utf-8"))

def discover(root, depth=4):
    for current, dirs, files in os.walk(root, followlinks=False):
        path = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith(".")
                         and not (path / d).is_symlink())
        if len(path.relative_to(root).parts) >= depth:
            dirs[:] = []
        if MARKERS.intersection(files):
            yield path, set(files)

def inherited_manager(path, root):
    for parent in path.parents:
        if not parent.is_relative_to(root):
            break
        if (parent / "package.json").is_file():
            pkg = json.loads((parent / "package.json").read_text(encoding="utf-8"))
            explicit = pkg.get("packageManager", "").split("@", 1)[0]
            if explicit:
                return explicit
        locks = {manager for lock, manager in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"),
                  ("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"))
                 if (parent / lock).is_file()}
        if len(locks) > 1:
            return "conflicting"
        if locks:
            return next(iter(locks))
    return None

def detect(root):
    root = Path(root).resolve()
    checks, setup, projects, warnings = [], [], [], []
    def add(target, path, name, argv, quick=False, timeout=300):
        cwd = path.relative_to(root).as_posix()
        target.append({"name": f"{cwd}:{name}", "argv": argv, "cwd": cwd,
                       "quick": quick, "timeout": timeout})
    for path, files in discover(root):
        cwd = path.relative_to(root).as_posix()
        if files.intersection(MARKERS - {"package.json"}):
            projects.append({"path": cwd, "language": "python"})
            manifest = "\n".join((path / f).read_text(encoding="utf-8", errors="replace")
                                 for f in ("pyproject.toml", "requirements.txt", "requirements-dev.txt")
                                 if (path / f).is_file()).lower()
            for entry in profile("python")["checks"]:
                if any(marker in files for marker in entry.get("files", [])) or (
                    entry.get("dependency") and entry["dependency"] in manifest):
                    add(checks, path, entry["name"], entry["argv"], entry["quick"], entry.get("timeout", 300))
            if (path / "tests").is_dir() and not any(c["cwd"] == cwd and c["name"].endswith(":pytest") for c in checks):
                warnings.append(f"{cwd}: tests found but pytest not declared; choose the correct test command")
            if "requirements.txt" in files:
                add(setup, path, "install-python", ["@python", "-m", "pip", "install", "-r", "requirements.txt"], timeout=900)
                if (path / "requirements-dev.txt").is_file():
                    add(setup, path, "install-python-dev", ["@python", "-m", "pip", "install", "-r", "requirements-dev.txt"], timeout=900)
            else:
                warnings.append(f"{cwd}: configure Python dependency installation for fresh CI if needed")
        if "package.json" in files:
            pkg = json.loads((path / "package.json").read_text(encoding="utf-8"))
            scripts = pkg.get("scripts", {})
            managers = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm",
                        "pnpm-lock.yaml": "pnpm", "yarn.lock": "yarn"}
            locks = {m for f, m in managers.items() if f in files}
            explicit = pkg.get("packageManager", "").split("@", 1)[0]
            if (explicit and explicit not in {"npm", "pnpm", "yarn"}) or len(locks) > 1 or (
                explicit and locks and explicit not in locks):
                warnings.append(f"{cwd}: unsupported or conflicting package manager; configure manually")
                continue
            manager = explicit or next(iter(locks), None) or inherited_manager(path, root) or "npm"
            if manager not in {"npm", "pnpm", "yarn"}:
                warnings.append(f"{cwd}: unsupported or conflicting inherited manager; configure manually")
                continue
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            language = "typescript" if "typescript" in deps or "tsconfig.json" in files else "javascript"
            projects.append({"path": cwd, "language": language, "manager": manager})
            groups = profile("typescript")["scripts"]
            for group in groups:
                for name in group["names"]:
                    if name in scripts:
                        add(checks, path, name, [manager, "run", name], group["quick"], group["timeout"])
                        break
            if manager == "npm" and "npm" in locks:
                add(setup, path, "install-node", ["npm", "ci"], timeout=900)
            elif manager == "pnpm" and "pnpm" in locks:
                add(setup, path, "install-node", ["pnpm", "install", "--frozen-lockfile"], timeout=900)
            elif manager == "yarn" and "yarn" in locks:
                warnings.append(f"{cwd}: select Yarn install flags appropriate for your Yarn version")
            else:
                warnings.append(f"{cwd}: no local lockfile; configure workspace/root installation manually")
    if not checks:
        warnings.append("No checks detected; define at least one explicitly")
    elif not any(c["quick"] for c in checks):
        warnings.append("No quick checks detected; mark a suitable check quick manually")
    return {"version": 1, "projects": projects, "warnings": warnings, "checks": checks, "setup": setup}

def write_new(root, relative, content):
    dest = root / relative
    if dest.exists() or dest.is_symlink():
        print(f"Preserved {relative}")
        return False
    if not dest.resolve().is_relative_to(root):
        raise ValueError(f"Installation path escapes target: {relative}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x", encoding="utf-8") as f:
        f.write(content)
    print(f"Created {relative}")
    return True

def install(root, config, ci=False):
    root = Path(root).resolve()
    validate(config, root)
    write_new(root, "engineering.json", json.dumps(config, indent=2) + "\n")
    write_new(root, ".engineering/verify.py", (HOME / "verify.py").read_text(encoding="utf-8"))
    write_new(root, ".engineering/.gitignore", "reports/\n__pycache__/\n")
    for template in sorted((HOME / "templates").glob("*.md")):
        write_new(root, f".engineering/templates/{template.name}", template.read_text(encoding="utf-8"))
    if ci:
        write_new(root, ".github/workflows/engineering.yml",
                  (HOME / "workflows" / "engineering.yml").read_text(encoding="utf-8"))

def install_skills(target):
    root = Path(target).expanduser().resolve()
    for skill in sorted((HOME / "skills").glob("*/SKILL.md")):
        write_new(root, f"{skill.parent.name}/SKILL.md", skill.read_text(encoding="utf-8"))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path("."))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ci", action="store_true", help="Include a CI workflow template")
    parser.add_argument("--skills-dir", type=Path, help="Explicit global or project skill destination")
    args = parser.parse_args()
    root = args.project.resolve()
    try:
        if not root.is_dir():
            raise ValueError("Project directory does not exist")
        if args.skills_dir is not None:
            if args.apply:
                install_skills(args.skills_dir)
            else:
                print(f"Would install skills in {args.skills_dir}")
            return 0
        config = detect(root)
        print(json.dumps(config, indent=2))
        if args.apply:
            existing = root / "engineering.json"
            if existing.is_file():
                config = json.loads(existing.read_bytes())
            install(root, config, args.ci)
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"Bootstrap error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
