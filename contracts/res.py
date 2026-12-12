"""RES v1 reference validation and documentation; not an authorization engine."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator
import yaml

DOMAINS = ("project", "architecture", "environment", "verification", "policy", "review")
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "res-v1.schema.json"
if SCHEMA_PATH.is_file():
    SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
else:
    from importlib.resources import files
    SCHEMA = json.loads(files("aet_schema_data").joinpath("res-v1.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
MAX_BYTES = 256 * 1024
BEGIN = "<!-- AET:RES:BEGIN -->"
END = "<!-- AET:RES:END -->"


class ContractError(ValueError):
    """Invalid or unsupported contract."""


class StrictLoader(yaml.SafeLoader):
    """Safe YAML loader with duplicate/non-string key rejection."""


def mapping(loader, node):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ContractError("YAML mapping keys must be unique strings")
        result[key] = loader.construct_object(value_node)
    return result


StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping
)


def parse_yaml(raw: bytes):
    if len(raw) > MAX_BYTES:
        raise ContractError("Manifest exceeds 256 KiB")
    try:
        text = raw.decode("utf-8")
        depth = 0
        for count, token in enumerate(yaml.scan(text), 1):
            if count > 50000:
                raise ContractError("YAML token budget exceeded")
            if isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken,
                                  yaml.tokens.TagToken, yaml.tokens.DirectiveToken)):
                raise ContractError("YAML aliases, anchors, tags and directives are forbidden")
            if isinstance(token, (yaml.tokens.BlockMappingStartToken,
                                  yaml.tokens.BlockSequenceStartToken,
                                  yaml.tokens.FlowMappingStartToken,
                                  yaml.tokens.FlowSequenceStartToken)):
                depth += 1
                if depth > 32:
                    raise ContractError("YAML nesting budget exceeded")
            elif isinstance(token, (yaml.tokens.BlockEndToken,
                                    yaml.tokens.FlowMappingEndToken,
                                    yaml.tokens.FlowSequenceEndToken)):
                depth -= 1
        value = yaml.load(text, Loader=StrictLoader)
        # Reject timestamps, sets, bytes and non-finite numbers outside JSON's model.
        json.dumps(value, allow_nan=False)
        return value
    except (yaml.YAMLError, UnicodeError, TypeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("Invalid YAML syntax or unsupported scalar") from exc


def load_bundle(root: Path):
    root = root.resolve()
    bundle = {}
    for domain in DOMAINS:
        path = root / ".engineering" / f"{domain}.yaml"
        if not path.resolve().is_relative_to(root) or not path.is_file():
            raise ContractError(f"Missing or escaping manifest: {domain}.yaml")
        with path.open("rb") as stream:
            bundle[domain] = parse_yaml(stream.read(MAX_BYTES + 1))
    validate(bundle)
    return bundle


def get(bundle, domain, field):
    return bundle[domain][field]["value"]


def known(bundle, domain, field):
    return bundle[domain][field]["status"] == "confirmed"


def unique_ids(values, label):
    ids = [v["id"] for v in values]
    if len(ids) != len(set(ids)):
        raise ContractError(f"Duplicate {label} IDs")
    return set(ids)


def portable_path(path):
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise ContractError("Control character in project path")
    if path == ".":
        return
    reserved = {"CON", "PRN", "AUX", "NUL", *("COM"+str(i) for i in range(1,10)),
                *("LPT"+str(i) for i in range(1,10))}
    for part in path.split("/"):
        if (not part or part in {".", ".."} or part.endswith((".", " "))
                or part.split(".")[0].upper() in reserved
                or any(c in part for c in '<>:"\\|?*')):
            raise ContractError(f"Non-portable project path: {path!r}")


def check_paths(value):
    # Explicitly traverse only contract fields that represent repository paths.
    for c in get(value, "architecture", "components") or []:
        portable_path(c["path"])
    for domain, key in (("project", "requirements"), ("architecture", "decisions"),
                        ("policy", "writable_paths"), ("policy", "protected_paths")):
        for p in get(value, domain, key) or []:
            portable_path(p)
    deployment = get(value, "project", "deployment")
    if deployment:
        portable_path(deployment["runbook"])
    commands = []
    for runtime in get(value, "environment", "runtimes") or []:
        pm = runtime["package_manager"]
        if pm and pm["lockfile"] is not None:
            portable_path(pm["lockfile"])
    for service in get(value, "environment", "services") or []:
        if service["config"] is not None:
            portable_path(service["config"])
        if service["readiness"]:
            commands.append(service["readiness"])
    for key in ("setup", "migrations", "seed"):
        commands.extend(get(value, "environment", key) or [])
    commands.extend(c["command"] for c in get(value, "verification", "checks") or [])
    for command in commands:
        portable_path(command["cwd"])
        if any("\0" in arg for arg in command["argv"]):
            raise ContractError("NUL in command argument")


def validate(bundle):
    errors = sorted(VALIDATOR.iter_errors(bundle), key=lambda e: str(list(e.absolute_path)))
    if errors:
        err = errors[0]
        # Report field path, not full input values (which may contain sensitive data).
        raise ContractError(f"Schema violation at /{'/'.join(map(str, err.absolute_path))}: {err.validator}")
    check_paths(bundle)
    components = unique_ids(get(bundle, "architecture", "components") or [], "component")
    runtimes = unique_ids(get(bundle, "environment", "runtimes") or [], "runtime")
    services_list = get(bundle, "environment", "services") or []
    services = unique_ids(services_list, "service")
    secrets = unique_ids(get(bundle, "environment", "secrets") or [], "secret")
    checks = get(bundle, "verification", "checks") or []
    unique_ids(checks, "check")
    for edge in get(bundle, "architecture", "allowed_dependencies") or []:
        if edge["from"] == edge["to"] or not {edge["from"], edge["to"]} <= components:
            raise ContractError("Invalid architectural dependency")
    for check in checks:
        if check["component"] is not None and check["component"] not in components:
            raise ContractError("Check references unknown component")
        if not set(check["runtime_ids"]) <= runtimes or not set(check["service_ids"]) <= services:
            raise ContractError("Check references unknown runtime or service")
        if "quick" in check["profiles"] and check["service_ids"]:
            raise ContractError("Quick checks must not require provisioned services")
    graph = {}
    bound_variables = set()
    for service in services_list:
        deps = set(service["depends_on"])
        if not deps <= services or not set(service["secret_refs"]) <= secrets:
            raise ContractError("Service references unknown service or secret")
        if service["adapter"] == "external-test" and service["lifecycle"] != "external-test":
            raise ContractError("External-test adapter requires external-test lifecycle")
        if service["adapter"] != "external-test" and service["lifecycle"] != "per-run":
            raise ContractError("Managed services must be per-run")
        if service["adapter"] in {"compose", "external-test", "custom"} and not service["config"]:
            raise ContractError("Service adapter requires explicit configuration")
        for binding in service["bindings"]:
            variable = binding["environment_variable"]
            if variable in bound_variables:
                raise ContractError("Duplicate service environment binding")
            bound_variables.add(variable)
        graph[service["id"]] = deps
    # Kahn-style elimination; cycles cannot be provisioned.
    while graph:
        leaves = {node for node, deps in graph.items() if not deps}
        if not leaves:
            raise ContractError("Service dependency cycle")
        graph = {node: deps - leaves for node, deps in graph.items() if node not in leaves}
    budgets = get(bundle, "policy", "budgets")
    if budgets:
        if budgets["command_seconds"] > budgets["run_seconds"]:
            raise ContractError("Command budget exceeds run budget")
        commands = [c["command"] for c in checks]
        for key in ("setup", "migrations", "seed"):
            commands.extend(get(bundle, "environment", key) or [])
        commands.extend(s["readiness"] for s in services_list if s["readiness"])
        if any(c["timeout_seconds"] > budgets["command_seconds"] for c in commands):
            raise ContractError("Declared command timeout exceeds policy budget")
    return bundle


BASE = {
    "project": ("identity", "maintainers"),
    "architecture": ("components", "allowed_dependencies"),
    "environment": ("runtimes", "services", "setup", "migrations", "seed", "secrets"),
    "verification": ("checks",),
    "policy": ("sandbox", "network", "writable_paths", "protected_paths",
               "environment_allowlist", "budgets", "production_access", "approval_authority"),
}
REVIEW = {"review": ("implementer", "reviewer", "fresh_session"),
          "project": ("requirements",)}
RELEASE = {"project": ("deployment", "requirements"),
           "verification": ("protected_suite",), "policy": ("signing_identity",),
           "review": ("approval_mode",)}


def readiness(bundle, operation):
    """Planning readiness only. Never grants authority or claims enforcement."""
    validate(bundle)
    if operation not in {"docs", "verify", "services", "review", "release"}:
        raise ContractError("Unknown readiness operation")
    required = {}
    if operation == "services":
        required.update({d: BASE[d] for d in ("project", "environment", "policy")})
    elif operation != "docs":
        required.update(BASE)
    if operation in {"review", "release"}:
        for domain, fields in {**REVIEW, "verification": ("protected_suite",), "policy": ("signing_identity",)}.items():
            required[domain] = required.get(domain, ()) + fields
    if operation == "release":
        for domain, fields in RELEASE.items():
            required[domain] = tuple(dict.fromkeys(required.get(domain, ()) + fields))
    blockers = []
    for domain, fields in required.items():
        for field in fields:
            if not known(bundle, domain, field):
                blockers.append(f"{domain}.{field}: {bundle[domain][field]['status']}")
    if operation != "docs":
        protected = set(get(bundle, "policy", "protected_paths") or [])
        for p in (".engineering", ".github/workflows", "AGENTS.md"):
            if p not in protected:
                blockers.append(f"policy.protected_paths: missing {p}")
        writable = get(bundle, "policy", "writable_paths") or []
        def overlaps(a, b):
            a, b = a.casefold(), b.casefold()
            return a == "." or b == "." or a == b or a.startswith(b+"/") or b.startswith(a+"/")
        if any(overlaps(w, p) for w in writable for p in protected):
            blockers.append("policy.writable_paths: overlaps protected paths")
        if operation != "services" and not any("quick" in c["profiles"] for c in get(bundle, "verification", "checks") or []):
            blockers.append("verification.checks: no quick profile")
        for runtime in get(bundle, "environment", "runtimes") or []:
            if runtime["kind"] == "node" and not runtime["package_manager"]:
                blockers.append(f"environment.runtimes.{runtime['id']}: package manager missing")
    return {"operation": operation, "ready_for_planning": not blockers,
            "blockers": blockers, "authorized": False}


def render_readme(bundle):
    validate(bundle)
    lines = [BEGIN, "## Engineering context (RES v1)", "",
             "Generated from .engineering/*.yaml. Edit the manifests, not this section.", ""]
    for domain in DOMAINS:
        lines.extend([f"### {domain.title()}", ""])
        for field in sorted(k for k in bundle[domain] if k != "schema_version"):
            record = bundle[domain][field]
            # Escape backticks and angle brackets in inline JSON, including marker injection.
            encoded = json.dumps(record, sort_keys=True, ensure_ascii=True, allow_nan=False)
            encoded = encoded.replace(chr(96), r"\u0060").replace("<", r"\u003c").replace(">", r"\u003e")
            lines.append(f"- {field}: " + chr(96) + encoded + chr(96))
        lines.append("")
    lines.extend(["### Planning blockers", ""])
    for operation in ("verify", "services", "review", "release"):
        result = readiness(bundle, operation)
        lines.append(f"- {operation}: " + ("none" if not result["blockers"] else "; ".join(result["blockers"])))
    lines.extend(["", END])
    return "\n".join(lines)


def merge_readme(existing, bundle):
    section = render_readme(bundle)
    starts, ends = existing.count(BEGIN), existing.count(END)
    if not starts and not ends:
        separator = "" if not existing else ("\n" if existing.endswith("\n") else "\n\n")
        return existing + separator + section + "\n"
    if starts != 1 or ends != 1:
        raise ContractError("Ambiguous README markers")
    a, b = existing.index(BEGIN), existing.index(END)
    if a >= b or (a and existing[a-1] != "\n") or (b and existing[b-1] != "\n"):
        raise ContractError("Malformed README markers")
    if a + len(BEGIN) < len(existing) and existing[a+len(BEGIN)] not in "\r\n":
        raise ContractError("Malformed README opening marker")
    if b + len(END) < len(existing) and existing[b+len(END)] not in "\r\n":
        raise ContractError("Malformed README closing marker")
    return existing[:a] + section + existing[b+len(END):]


def migrate_legacy(raw):
    """Return lossless, non-executable proposal for prototype engineering.json."""
    def no_duplicates(items):
        result = {}
        for k, v in items:
            if k in result:
                raise ContractError("Duplicate legacy JSON key")
            result[k] = v
        return result
    if len(raw) > MAX_BYTES:
        raise ContractError("Legacy config exceeds size limit")
    try:
        old = json.loads(raw, object_pairs_hook=no_duplicates)
        json.dumps(old, allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise ContractError("Invalid legacy JSON") from exc
    if not isinstance(old, dict) or (type(old.get("version", 1)) is not int or old.get("version", 1) != 1) or not isinstance(old.get("checks"), list):
        raise ContractError("Unsupported legacy format")
    bundle = {domain: {"schema_version": 1, **{
        key: {"status": "unknown", "value": None, "source": None,
              "reason": "Requires maintainer confirmation after migration"}
        for key in SCHEMA["$defs"][domain]["properties"] if key != "schema_version"}}
        for domain in DOMAINS}
    source = "prototype engineering.json"
    def inferred(value):
        return {"status": "inferred", "value": value, "source": source,
                "reason": "Legacy proposal; review before confirming"}
    def command(c):
        if not isinstance(c, dict) or not isinstance(c.get("argv"), list) or type(c.get("quick", False)) is not bool:
            raise ContractError("Invalid legacy command")
        return {"argv": c["argv"], "cwd": c.get("cwd", "."), "timeout_seconds": c.get("timeout", 300)}
    checks = []
    for i, c in enumerate(old["checks"], 1):
        if not isinstance(c, dict):
            raise ContractError("Invalid legacy check")
        checks.append({"id": f"legacy-{i}", "name": c.get("name", f"legacy-{i}"),
                       "component": None, "command": command(c), "kind": "other",
                       "profiles": ["quick", "full"] if c.get("quick") is True else ["full"],
                       "runtime_ids": [], "service_ids": []})
    if checks:
        bundle["verification"]["checks"] = inferred(checks)
    if "setup" in old:
        if not isinstance(old["setup"], list):
            raise ContractError("Invalid legacy setup")
        bundle["environment"]["setup"] = inferred([command(c) for c in old["setup"]])
    validate(bundle)
    return {"bundle": bundle, "legacy": copy.deepcopy(old),
            "legacy_sha256": hashlib.sha256(raw).hexdigest(),
            "warnings": ["Original file must be retained; all migrated fields require confirmation.",
                         "Legacy project hints and unrecognized fields retained in legacy, not activated."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["validate", "readiness", "readme", "migrate-legacy"])
    parser.add_argument("--project", type=Path, default=Path("."))
    parser.add_argument("--operation", default="verify")
    args = parser.parse_args()
    try:
        if args.action == "migrate-legacy":
            with (args.project / "engineering.json").open("rb") as f:
                result = migrate_legacy(f.read(MAX_BYTES + 1))
        else:
            bundle = load_bundle(args.project)
            if args.action == "readme":
                print(render_readme(bundle))
                return 0
            result = readiness(bundle, args.operation) if args.action == "readiness" else {"valid": True}
        print(json.dumps(result, indent=2))
        return 1 if result.get("ready_for_planning") is False else 0
    except (OSError, ContractError) as exc:
        print(f"Contract error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
