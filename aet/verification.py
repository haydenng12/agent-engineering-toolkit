"""Protected black-box checks. Policy and approval enter through the operator CLI."""
from dataclasses import asdict
import hashlib
from importlib import metadata
from pathlib import Path
import re
import time

from contracts import res
from . import context_workspace, environment, project, sandbox, sandbox_git, sandbox_policy
from .environment_contract import digest
from .harness import Role
from .harness_contract import require_digest
from . import verification_evidence as evidence


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise res.ContractError("Unexpected or missing verification fields")


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9.-]{0,63}", value):
        raise res.ContractError("Invalid verification identifier")


def policy(value):
    fields(value, "version project revision criteria signer max_age mode context stage checks")
    if type(value["version"]) is not int or value["version"] != 1:
        raise res.ContractError("Unsupported verification policy")
    for key in ("project", "revision", "criteria", "signer"):
        identifier(value[key])
    if type(value["max_age"]) is not int or not 1 <= value["max_age"] <= 86400:
        raise res.ContractError("Invalid evidence lifetime")
    if value["mode"] not in ("quick", "full"):
        raise res.ContractError("Unknown environment profile")
    if value["context"] is not None:
        require_digest(value["context"])
        if not isinstance(value["stage"], str) or not re.fullmatch(r"[0-9]{2}_[a-z][a-z0-9-]{0,40}", value["stage"]):
            raise res.ContractError("Invalid verifier stage")
    elif value["stage"] is not None:
        raise res.ContractError("Workflow stage requires context")
    checks = value["checks"]
    if not isinstance(checks, list) or not 1 <= len(checks) <= 64:
        raise res.ContractError("Expected protected checks")
    seen = set()
    for check in checks:
        fields(check, "id argv stdout_sha256")
        identifier(check["id"])
        if check["id"] in seen:
            raise res.ContractError("Duplicate protected check")
        seen.add(check["id"])
        argv = sandbox.command(check["argv"])
        if not re.fullmatch(r"/(?:usr/(?:local/)?)?bin/[A-Za-z0-9._+-]+", argv[0]):
            raise res.ContractError("Protected command requires an absolute image executable")
        require_digest(check["stdout_sha256"])
        if check["stdout_sha256"] == "sha256:" + hashlib.sha256(b"").hexdigest():
            raise res.ContractError("Empty output cannot establish a protected observation")
    return value


def controller():
    dist = metadata.distribution("agent-engineering-toolkit")
    # Include installed code, workers, schemas and data, excluding generated caches.
    entries = {str(p): project.digest(dist.locate_file(p).read_bytes()) for p in dist.files or ()
               if p.parts[0] in {"aet", "contracts", "aet_schema_data"} and "__pycache__" not in p.parts}
    if "aet/verification.py" not in entries or Path(__file__).resolve() != dist.locate_file("aet/verification.py").resolve():
        raise res.ContractError("Use the trusted installed controller outside the source checkout")
    return {"version": dist.version, "distribution": digest(entries)}


def plan(root, rules, grant, context):
    if grant.runtime != "runsc" or any(not name.isascii() for name in grant.files):
        raise res.ContractError("Protected verification requires runsc and portable ASCII source paths")
    bundle = project.load(root)
    if res.readiness(bundle, "verify")["blockers"]:
        raise res.ContractError("Repository is not ready for verification")
    reviewer = sandbox_policy.effective(grant, bundle, Role.REVIEWER)
    spec = environment.plan(root, grant, rules["mode"])
    if spec["manifest_sha256"] != digest(bundle):
        raise res.ContractError("Manifest changed during planning")
    commit = sandbox_git.git_read(root, ["rev-parse", "--verify", "HEAD^{commit}"], 80).strip().decode("ascii")
    if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", commit):
        raise res.ContractError("Invalid baseline commit")
    context_info = None
    if rules["context"] is not None:
        if context is None:
            raise res.ContractError("Approved ICM package required")
        lock = context_workspace.validate(sandbox_policy.external_path(context, root), rules["context"])
        if (lock["snapshot"] != spec["snapshot_sha256"] or lock["manifest_sha256"] != spec["manifest_sha256"]
                or not lock["workflow"] or not any(s["id"] == rules["stage"] and s["role"] == "verifier"
                    and lock["stage"] in s["requires"] for s in lock["workflow"]["stages"])):
            raise res.ContractError("ICM source, declarations or verifier stage mismatch")
        context_info = {k: lock[k] for k in ("context_sha256", "stage", "compiler_sha256", "upstream", "artifacts")}
        context_info.update(workflow=digest(lock["workflow"]), verifier_stage=rules["stage"])
    elif context is not None:
        raise res.ContractError("Unexpected context package")
    return {"version": 1, "project": rules["project"], "policy": digest(rules), "suite": digest(rules["checks"]),
            "baseline": commit, "source": spec["source"], "snapshot": spec["snapshot_sha256"],
            "manifest": spec["manifest_sha256"], "grant": digest(asdict(reviewer)), "controller": controller(),
            "environment": spec["environment_lock"], "provision": spec["plan_sha256"], "context": context_info}


def observe(record, plan, expected_grant):
    backend = record.get("backend", {})
    bound = (backend.get("runtime") == "runsc" and backend.get("image") == plan["environment"]["images"][0]["image"]
             and record.get("snapshot") == plan["snapshot"] and record.get("grant_sha256") == expected_grant)
    return {"bound": bound, "closed": record.get("state") == "closed" and record.get("cleanup_confirmed") is True,
            "outcome": record["outcome"], "exit": record.get("exit_code"), "startup_error": bool(record.get("startup_error"))}


def execute(root, state, grant, rules, planned, nonce):
    started = int(time.time())
    result = environment.run(root, state, grant, rules["mode"], planned["provision"])
    provision = observe(result["workload"], planned, planned["environment"]["grant_sha256"])
    provision["bound"] &= result["identity_observed"] is True
    checks = []
    if provision == evidence.SUCCESS:
        for check in rules["checks"]:
            observed = hashlib.sha256()
            record = sandbox.execute(root, state, grant, Role.REVIEWER, check["argv"],
                                     expected_manifest=planned["manifest"], expected_grant=planned["grant"],
                                     expected_snapshot=planned["snapshot"], stdout_sink=observed.update)
            observation = observe(record, planned, planned["grant"])
            checks.append({"definition": digest(check), "process": observation,
                           "stdout_sha256": "sha256:" + observed.hexdigest()})
            if not observation["closed"]:
                break
    statement = {"version": 1, "plan": digest(planned), "challenge": nonce, "started": started,
                 "finished": int(time.time()), "provision": provision, "checks": checks}
    statement["verdict"] = evidence.evaluate(statement, rules)
    return statement
