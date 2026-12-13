"""Protected black-box checks. Policy and approval enter through the operator CLI."""
from dataclasses import asdict
import hashlib
from importlib import metadata
from pathlib import Path
import re
import stat
import time

from contracts import res
from . import context_workspace, environment, icm, project, sandbox, sandbox_git, sandbox_policy
from .environment_contract import digest
from .harness import Role
from .harness_contract import require_digest
from . import verification_evidence as evidence


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise evidence.VerificationError("Unexpected or missing verification fields")


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9.-]{0,63}", value):
        raise evidence.VerificationError("Invalid verification identifier")


def policy(value):
    evidence.validate_schema("policy", value)
    fields(value, "version project revision criteria signer max_age mode context stage checks runtime_sha256")
    require_digest(value["runtime_sha256"])
    if type(value["version"]) is not int or value["version"] != 1:
        raise evidence.VerificationError("Unsupported verification policy")
    for key in ("project", "revision", "criteria", "signer"):
        identifier(value[key])
    if type(value["max_age"]) is not int or not 1 <= value["max_age"] <= 86400:
        raise evidence.VerificationError("Invalid evidence lifetime")
    if value["mode"] not in ("quick", "full"):
        raise evidence.VerificationError("Unknown environment profile")
    if value["context"] is not None:
        require_digest(value["context"])
        if not isinstance(value["stage"], str) or not re.fullmatch(r"[0-9]{2}_[a-z][a-z0-9-]{0,40}", value["stage"]):
            raise evidence.VerificationError("Invalid verifier stage")
    elif value["stage"] is not None:
        raise evidence.VerificationError("Workflow stage requires context")
    checks = value["checks"]
    if not isinstance(checks, list) or not 1 <= len(checks) <= 64:
        raise evidence.VerificationError("Expected protected checks")
    seen = set()
    for check in checks:
        fields(check, "id argv stdout_sha256")
        identifier(check["id"])
        if check["id"] in seen:
            raise evidence.VerificationError("Duplicate protected check")
        seen.add(check["id"])
        argv = sandbox.command(check["argv"])
        if not re.fullmatch(r"/(?:usr/(?:local/)?)?bin/[A-Za-z0-9._+-]+", argv[0]):
            raise evidence.VerificationError("Protected command requires an absolute image executable")
        require_digest(check["stdout_sha256"])
        if check["stdout_sha256"] == "sha256:" + hashlib.sha256(b"").hexdigest():
            raise evidence.VerificationError("Empty output cannot establish a protected observation")
    return value


def controller():
    try:
        dist = metadata.distribution("agent-engineering-toolkit")
    except metadata.PackageNotFoundError:
        raise evidence.VerificationError("Installed controller metadata unavailable") from None
    # Include installed code, workers, schemas and data, excluding generated caches.
    entries = {p.as_posix(): project.digest(dist.locate_file(p).read_bytes()) for p in dist.files or ()
               if p.parts[0] in {"aet", "contracts", "aet_schema_data"} and "__pycache__" not in p.parts}
    if "aet/verification.py" not in entries or Path(__file__).resolve() != dist.locate_file("aet/verification.py").resolve():
        raise evidence.VerificationError("Use the trusted installed controller outside the source checkout")
    return {"version": dist.version, "distribution": digest(entries)}


def source_status(root, commit, source):
    """Describe approved working inputs relative to the baseline Git tree."""
    changes = {}
    for item in source:
        name = item["path"]
        parts = Path(name).parts
        if len(parts) > 32 or len(name) > 512:
            raise evidence.VerificationError("Source path exceeds verification limits")
        location = project.path_at(root, name)
        if not stat.S_ISREG(location.stat().st_mode) or location.stat().st_nlink != 1:
            raise evidence.VerificationError("Unsupported verification input")
        if any((parent / ".git").exists() for parent in location.parents if parent.is_relative_to(root) and parent != root):
            raise evidence.VerificationError("Nested repositories are unsupported")
        data = project.read_bytes(root, name, sandbox_policy.MAX_FILE)
        if project.digest(data) != item["sha256"] or data.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise evidence.VerificationError("Input changed or is an unresolved LFS pointer")
        tree = sandbox_git.git_read(root, ["ls-tree", "-z", commit, "--", name], 4096)
        if not tree:
            # An absent descendant can also name a path under a gitlink.
            for parent in Path(name).parents:
                if parent == Path("."):
                    break
                entry = sandbox_git.git_read(root, ["ls-tree", "-z", commit, "--", parent.as_posix()], 4096)
                if entry and not entry.startswith(b"040000 tree "):
                    raise evidence.VerificationError("Input traverses a non-tree Git object")
            changes[name] = "untracked"
            continue
        meta, sep, path = tree.partition(b"\t")
        mode, kind, oid = meta.split()
        if not sep or path != name.encode() + b"\0" or kind != b"blob" or mode not in (b"100644", b"100755"):
            raise evidence.VerificationError("Only regular Git blobs are supported")
        algorithm = "sha1" if len(oid) == 40 else "sha256"
        blob = hashlib.new(algorithm, b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        same_mode = (mode == b"100755") == (item["mode"] == 0o555)
        changes[name] = "unchanged" if same_mode and blob.encode() == oid else "modified"
    return changes


def plan(root, rules, grant, context):
    if grant.runtime != "runsc" or any(not name.isascii() for name in grant.files):
        raise evidence.VerificationError("Protected verification requires runsc and portable ASCII source paths")
    bundle = project.load(root)
    if res.readiness(bundle, "verify")["blockers"]:
        raise evidence.VerificationError("Repository is not ready for verification")
    reviewer = sandbox_policy.effective(grant, bundle, Role.REVIEWER)
    spec = environment.plan(root, grant, rules["mode"])
    if spec["manifest_sha256"] != digest(bundle):
        raise evidence.VerificationError("Manifest changed during planning")
    commit = sandbox_git.git_read(root, ["rev-parse", "--verify", "HEAD^{commit}"], 80).strip().decode("ascii")
    if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", commit):
        raise evidence.VerificationError("Invalid baseline commit")
    context_info = None
    if rules["context"] is not None:
        if context is None:
            raise evidence.VerificationError("Approved ICM package required")
        lock = context_workspace.validate(sandbox_policy.external_path(context, root), rules["context"])
        if (lock["policy"] != digest({**rules, "context": None, "stage": None})
                or lock["snapshot"] != spec["snapshot_sha256"] or lock["manifest_sha256"] != spec["manifest_sha256"]
                or not lock["workflow"] or not any(s["id"] == rules["stage"] and s["role"] == "verifier"
                    and s["requires"] == [lock["stage"]] for s in lock["workflow"]["stages"])):
            raise evidence.VerificationError("ICM source, declarations or verifier stage mismatch")
        if lock["source_analysis"] is not None:
            from . import dependency_analysis
            dependency_analysis.validate(root, lock["source_analysis"])
        for reference in lock["references"]:
            if reference["path"].startswith("_shared/extra-"):
                raw = project.read_bytes(root, reference["source"], context_workspace.MAX_FILE)
            else:
                domain = Path(reference["path"]).stem
                raw = icm.read(root, domain)[0] if project.layout(root) == "icm" else icm.render(domain, bundle[domain])
            if "sha256:" + project.digest(raw) != reference["sha256"]:
                raise evidence.VerificationError("ICM source reference changed")
        context_info = {k: lock[k] for k in ("context_sha256", "stage", "compiler_sha256", "upstream", "artifacts")}
        context_info.update(workflow=digest(lock["workflow"]), verifier_stage=rules["stage"])
    elif context is not None:
        raise evidence.VerificationError("Unexpected context package")
    return {"version": 1, "project": rules["project"], "policy": digest(rules), "suite": digest(rules["checks"]),
            "run_seconds": res.get(bundle, "policy", "budgets")["run_seconds"],
            "baseline": commit, "working_inputs": source_status(root, commit, spec["source"]), "source": spec["source"], "snapshot": spec["snapshot_sha256"],
            "manifest": spec["manifest_sha256"], "grant": digest(asdict(reviewer)), "controller": controller(),
            "environment": spec["environment_lock"], "provision": spec["plan_sha256"], "context": context_info}


class CanaryDetector:
    """Drop diagnostic bytes after testing a reserved synthetic credential marker."""
    marker = b"AET_CREDENTIAL_CANARY_"

    def __init__(self):
        self.stdout = hashlib.sha256()
        self.tails = {}
        self.detected = False

    def observe(self, stream, data):
        if stream == "stdout":
            self.stdout.update(data)
        window = self.tails.get(stream, b"") + data
        self.detected |= self.marker in window
        self.tails[stream] = window[-(len(self.marker) - 1):]


def receipt(record):
    backend = record.get("backend", {})
    return {"run": record["name"], "image": backend.get("image"), "runtime": backend.get("runtime"),
            "runtime_sha256": backend.get("runtime_sha256"),
            "snapshot": record.get("snapshot"), "grant": record.get("grant_sha256"),
            "lock": record.get("environment_lock_sha256"), "elapsed_ms": int(record["duration_seconds"] * 1000)}


def observe(record, plan, expected_grant, detector, runtime_sha256):
    backend = record.get("backend", {})
    bound = (backend.get("runtime") == "runsc" and backend.get("runtime_sha256") == runtime_sha256
             and backend.get("image") == plan["environment"]["images"][0]["image"]
             and record.get("snapshot") == plan["snapshot"] and record.get("grant_sha256") == expected_grant)
    return {"bound": bound, "closed": record.get("state") == "closed" and record.get("cleanup_confirmed") is True,
            "outcome": record["outcome"], "exit": record.get("exit_code"), "startup_error": bool(record.get("startup_error")),
            "credential_canary": detector.detected}


def execute(root, state, grant, rules, planned, nonce):
    started = int(time.time())
    start_tick = time.monotonic()
    deadline = start_tick + planned["run_seconds"]
    detector = CanaryDetector()
    result = environment.run(root, state, grant, rules["mode"], planned["provision"], stream_sink=detector.observe,
                             run_deadline=deadline, expected_runtime_sha256=rules["runtime_sha256"])
    provision = observe(result["workload"], planned, planned["environment"]["grant_sha256"], detector, rules["runtime_sha256"])
    provision["bound"] &= result["identity_observed"] is True
    checks = []
    receipts = [receipt(result["workload"])]
    if provision == evidence.SUCCESS:
        for check in rules["checks"]:
            if time.monotonic() >= deadline:
                break
            detector = CanaryDetector()
            record = sandbox.execute(root, state, grant, Role.REVIEWER, check["argv"],
                                     expected_manifest=planned["manifest"], expected_grant=planned["grant"],
                                     expected_snapshot=planned["snapshot"], stream_sink=detector.observe,
                                     run_deadline=deadline, expected_runtime_sha256=rules["runtime_sha256"])
            observation = observe(record, planned, planned["grant"], detector, rules["runtime_sha256"])
            receipts.append(receipt(record))
            checks.append({"definition": digest(check), "process": observation,
                           "stdout_sha256": "sha256:" + detector.stdout.hexdigest()})
            if not observation["closed"] or observation["outcome"] == "cancelled":
                break
    # Include cleanup and scheduling overhead without rewriting workload outcomes.
    elapsed_ms = int((time.monotonic() - start_tick) * 1000)
    statement = {"version": 1, "plan": digest(planned), "challenge": nonce, "started": started,
                 "finished": int(time.time()), "run_elapsed_ms": elapsed_ms, "provision": provision, "checks": checks, "receipts": receipts}
    statement["verdict"] = evidence.evaluate(statement, rules, planned)
    evidence.validate_schema("statement", statement)
    return statement
