"""Pure runtime/package-manager planning. No project subprocess execution."""
import json
from importlib.resources import files
from pathlib import PurePosixPath
import re

from contracts.res import ContractError

MATRIX = json.loads(files("aet").joinpath("compatibility.json").read_text(encoding="utf-8"))
EXACT = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)


def manager_key(name, version):
    if name == "yarn":
        return "yarn-classic" if version.startswith("1.") else "yarn-modern"
    return name


def resolve(runtime):
    kind = runtime["kind"]
    version = runtime["version"]
    manager = runtime["package_manager"]
    if kind not in ("node", "python") or not EXACT.fullmatch(version):
        raise ContractError("Unsupported runtime or non-exact runtime version")
    family = MATRIX[kind]
    if version not in family["runtime_versions"]:
        raise ContractError(f"Runtime version not in compatibility matrix: {kind} {version}")
    if not manager:
        raise ContractError("Package manager must be declared")
    name, mv = manager["name"], manager["version"]
    key = manager_key(name, mv)
    entry = family["managers"].get(key)
    if not EXACT.fullmatch(mv) or not entry or mv not in entry["versions"]:
        raise ContractError(f"Unsupported exact manager version: {name} {mv}")
    lock = manager["lockfile"]
    if not lock or PurePosixPath(lock).name not in entry["lockfiles"]:
        raise ContractError("Missing or incompatible lockfile declaration")
    cwd = str(PurePosixPath(lock).parent)
    if key == "npm":
        args = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
    elif key == "pnpm":
        args = ["pnpm", "install", "--frozen-lockfile", "--ignore-scripts"]
    elif key == "yarn-classic":
        args = ["yarn", "install", "--frozen-lockfile", "--ignore-scripts", "--non-interactive"]
    elif key == "yarn-modern":
        args = ["yarn", "install", "--immutable", "--mode=skip-build"]
    elif key == "pip":
        args = ["python", "-m", "pip", "install", "--require-hashes", "-r", PurePosixPath(lock).name]
    elif key == "uv":
        args = ["uv", "sync", "--locked", "--no-install-project"]
    else:
        args = ["poetry", "sync", "--no-root", "--no-interaction"]
    baseline = MATRIX["evidence"]["verified_baseline"]
    evidence = "verified-baseline" if version in baseline[f"{kind}_versions"] else "candidate-unverified"
    return {"runtime_id": runtime["id"], "runtime": kind, "runtime_version": version,
            "compatibility_evidence": evidence,
            "manager": key, "manager_version": mv, "lockfile": lock,
            "install": {"argv": args, "cwd": cwd},
            "requires_isolation": True}


def node_invocation(key, node, modules, argv):
    """Resolve trusted provisioned CLI without Windows .cmd or shell interpolation."""
    from pathlib import Path
    entry = MATRIX["node"]["managers"].get(key)
    if not entry:
        raise ContractError("Unknown Node manager")
    base = Path(modules).resolve()
    cli = (base / entry["entry"]).resolve()
    if not cli.is_relative_to(base) or not cli.is_file():
        raise ContractError("Provisioned manager CLI not found or escapes tools directory")
    return [str(node), str(cli), *argv]
