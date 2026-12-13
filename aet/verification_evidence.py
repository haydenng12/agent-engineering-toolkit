"""Offline SSHSIG verification and bounded, canonical evidence artifacts."""
import json
from functools import lru_cache
from importlib.resources import files
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

from jsonschema import Draft202012Validator

from contracts import res
from . import project, sandbox_policy
from .environment_contract import digest, validate_lock
from .harness_contract import require_digest
from .transactions import fsync_dir


class VerificationError(res.ContractError):
    """A fixed verification diagnostic safe to display to the caller."""

LIMIT = 2 * 1024 * 1024
NAMESPACE = "aet.verification.v1"
SUCCESS = {"bound": True, "closed": True, "outcome": "completed", "exit": 0, "startup_error": False, "credential_canary": False}


@lru_cache(maxsize=2)
def validator(name):
    filename = "verification-" + name + "-v1.schema.json"
    source = Path(__file__).resolve().parents[1] / "schemas" / filename
    asset = source if source.is_file() else files("aet_schema_data").joinpath(filename)
    return Draft202012Validator(json.loads(asset.read_text(encoding="utf-8")))


def validate_schema(name, value):
    if not validator(name).is_valid(value):
        raise VerificationError("Invalid protected " + name + " schema")


def load(path):
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise VerificationError("Evidence input must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise VerificationError("Verification input exceeds size limit")

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise VerificationError("Duplicate verification field")
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
        pending = [(value, 0)]
        while pending:
            item, depth = pending.pop()
            if depth > 48:
                raise VerificationError("Verification JSON exceeds depth limit")
            if isinstance(item, (dict, list)):
                pending.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
        return value
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise VerificationError("Invalid verification JSON") from None


def invalid(_):
    raise VerificationError("Non-finite JSON number")


def challenge(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-f]{2}){16,32}", value):
        raise VerificationError("Expected a fresh operator challenge of 16 to 32 bytes in hex")
    return value


def process(value):
    from .verification import fields
    fields(value, "bound closed outcome exit startup_error credential_canary")
    if any(type(value[k]) is not bool for k in ("bound", "closed", "startup_error", "credential_canary")):
        raise VerificationError("Invalid controller observation")
    code = value["exit"]
    if code is not None and (type(code) is not int or not 0 <= code <= 255):
        raise VerificationError("Invalid observed exit code")
    status = value["outcome"]
    if status not in ("completed", "failed", "error", "blocked", "oom", "timed_out", "cancelled",
                      "output_limit", "watchdog_failed", "service_failed"):
        raise VerificationError("Unknown process outcome")
    if (status == "completed" and code != 0) or (status == "failed" and code in (0, None)):
        raise VerificationError("Contradictory exit status")
    if not value["bound"] or not value["closed"] or value["startup_error"] or value["credential_canary"]:
        return "blocked"
    return {"completed": "passed", "failed": "failed"}.get(status, "blocked")


def validate_plan(planned, rules):
    """Cross-check identities that can be recomputed without candidate access."""
    from .verification import fields
    fields(planned, "version project policy suite baseline run_seconds working_inputs source snapshot manifest "
                    "grant controller environment provision context")
    for key in ("snapshot", "manifest", "grant", "provision"):
        require_digest(planned[key])
    fields(planned["controller"], "version distribution")
    require_digest(planned["controller"]["distribution"])
    if not isinstance(planned["controller"]["version"], str) or not planned["controller"]["version"]:
        raise VerificationError("Missing controller version")
    lock = validate_lock(planned["environment"])
    images = lock["images"]
    if not isinstance(images, list) or not images or not isinstance(images[0], dict):
        raise VerificationError("Missing workload image")
    image = require_digest(images[0].get("image"))
    resources = lock["resources"]
    if (type(planned["version"]) is not int or planned["version"] != 1
            or type(planned["run_seconds"]) is not int or not 1 <= planned["run_seconds"] <= 2147483647
            or planned["project"] != rules["project"] or planned["policy"] != digest(rules)
            or planned["suite"] != digest(rules["checks"])
            or not isinstance(planned["baseline"], str)
            or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", planned["baseline"])
            or not isinstance(planned["source"], list) or digest(planned["source"]) != planned["snapshot"]
            or lock["snapshot_sha256"] != planned["snapshot"] or lock["manifest_sha256"] != planned["manifest"]
            or not isinstance(resources, dict) or digest(resources) != lock["grant_sha256"]
            or resources.get("image") != image or resources.get("runtime") != "runsc"
            or not isinstance(lock["requirements"], dict) or lock["requirements"].get("runtime") != "runsc"
            or images[0].get("service") != "workload"):
        raise VerificationError("Inconsistent approved plan")
    files = resources.get("files")
    if not isinstance(files, (list, tuple)) or not files:
        raise VerificationError("Missing approved source files")
    paths = sorted(sandbox_policy.paths(list(files), sandbox_policy.MAX_FILES))
    inputs = planned["working_inputs"]
    if (not isinstance(inputs, dict) or set(inputs) != set(paths) or len(planned["source"]) != len(paths)
            or any(s not in ("unchanged", "modified", "untracked") for s in inputs.values())):
        raise VerificationError("Inconsistent source selection")
    for path, item in zip(paths, planned["source"]):
        fields(item, "path size mode sha256")
        if (item["path"] != path or not path.isascii() or type(item["size"]) is not int
                or not 0 <= item["size"] <= sandbox_policy.MAX_FILE
                or type(item["mode"]) is not int or item["mode"] not in (0o444, 0o555)
                or not isinstance(item["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])):
            raise VerificationError("Invalid source identity")
    context = planned["context"]
    if rules["context"] is None:
        if context is not None:
            raise VerificationError("Unexpected plan context")
    elif (not isinstance(context, dict) or context.get("context_sha256") != rules["context"]
          or context.get("verifier_stage") != rules["stage"]):
        raise VerificationError("Plan context differs from policy")


def evaluate(statement, policy, planned):
    from .verification import fields
    fields(statement, "version plan challenge started finished run_elapsed_ms provision checks receipts" +
           (" verdict" if "verdict" in statement else ""))
    if type(statement["version"]) is not int or statement["version"] != 1:
        raise VerificationError("Unsupported evidence version")
    validate_plan(planned, policy)
    if statement["plan"] != digest(planned):
        raise VerificationError("Statement plan mismatch")
    challenge(statement["challenge"])
    if any(type(statement[k]) is not int for k in ("started", "finished")) or not 0 <= statement["started"] <= statement["finished"]:
        raise VerificationError("Invalid evidence timestamps")
    provision = process(statement["provision"])
    checks = statement["checks"]
    if not isinstance(checks, list) or len(checks) > len(policy["checks"]):
        raise VerificationError("Invalid observed check set")
    receipts = statement["receipts"]
    if not isinstance(receipts, list) or len(receipts) != 1 + len(checks):
        raise VerificationError("Missing or extra workload receipts")
    seen = set()
    for index, receipt in enumerate(receipts):
        fields(receipt, "run image runtime runtime_sha256 snapshot grant lock elapsed_ms")
        run = receipt["run"]
        if not isinstance(run, str) or not re.fullmatch(r"aet-[a-f0-9]{32}", run) or run in seen:
            raise VerificationError("Invalid or reused workload receipt")
        seen.add(run)
        if type(receipt["elapsed_ms"]) is not int or receipt["elapsed_ms"] < 0:
            raise VerificationError("Invalid observed duration")
        for field in ("image", "runtime_sha256", "snapshot", "grant", "lock"):
            if receipt[field] is not None:
                require_digest(receipt[field])
        if receipt["runtime"] not in (None, "runsc"):
            raise VerificationError("Unapproved runtime")
        if index:
            fields(checks[index-1], "definition process stdout_sha256")
        observation = statement["provision"] if index == 0 else checks[index-1]["process"]
        process(observation)
        if observation["bound"]:
            lock = planned["environment"]
            required = {"image": lock["images"][0]["image"], "runtime": "runsc", "snapshot": planned["snapshot"],
                        "runtime_sha256": policy["runtime_sha256"],
                        "grant": lock["grant_sha256"] if index == 0 else planned["grant"],
                        "lock": lock["lock_sha256"] if index == 0 else None}
            if any(receipt[k] != v for k, v in required.items()):
                raise VerificationError("Observed workload bindings disagree with approved plan")
        if index < len(receipts) - 1 and (observation["outcome"] == "cancelled" or not observation["closed"]):
            raise VerificationError("Workload recorded after cancellation or incomplete cleanup")
    # Each duration is rounded to milliseconds. Epoch timestamps truncate to seconds.
    elapsed = sum(r["elapsed_ms"] for r in receipts)
    window = statement["finished"] - statement["started"]
    total = statement["run_elapsed_ms"]
    if type(total) is not int or total < 0 or abs(total - window * 1000) > 1000:
        raise VerificationError("Invalid total verification duration")
    if elapsed > total + len(receipts):
        raise VerificationError("Sequential workload durations exceed observation window")
    if provision != "passed":
        if checks:
            raise VerificationError("Checks recorded after failed provisioning")
        return "blocked"
    verdict = "passed"
    for definition, result in zip(policy["checks"], checks):
        fields(result, "definition process stdout_sha256")
        if result["definition"] != digest(definition):
            raise VerificationError("Protected check identity mismatch")
        observed = require_digest(result["stdout_sha256"])
        status = process(result["process"])
        if status == "blocked":
            verdict = "blocked"
        elif verdict != "blocked" and (status == "failed" or observed != definition["stdout_sha256"]):
            verdict = "failed"
    budget = planned["run_seconds"]
    if total >= budget * 1000:
        return "blocked"
    return verdict if len(checks) == len(policy["checks"]) else "blocked"


def sshsig(args, payload):
    if os.name == "nt":
        binary = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
    else:
        binary = shutil.which("ssh-keygen", path="/usr/bin:/bin")
    if not binary:
        raise VerificationError("OpenSSH ssh-keygen unavailable")
    try:
        result = subprocess.run([binary, "-Y", *args], input=payload, capture_output=True,
                                env={k: os.environ[k] for k in ("SystemRoot", "PROGRAMDATA") if k in os.environ},
                                cwd=tempfile.gettempdir(), timeout=10, check=False)
    except subprocess.TimeoutExpired:
        raise VerificationError("OpenSSH operation timed out") from None
    if result.returncode:
        raise VerificationError("OpenSSH signature or signer authorization failed")
    return result.stdout


def sign(statement, key):
    return {"statement": statement, "signature": sshsig(["sign", "-q", "-n", NAMESPACE, "-f", str(key), "-"],
                                                         project.json_bytes(statement)).decode("ascii").replace("\r\n", "\n")}


def verify(bundle, planned, policy, nonce, signers, now=None):
    from .verification import fields, policy as validate_policy
    validate_policy(policy)
    fields(bundle, "statement signature")
    statement, signature = bundle["statement"], bundle["signature"]
    if not isinstance(signature, str) or not signature.isascii() or not 1 <= len(signature) <= 16384:
        raise VerificationError("Invalid SSH signature encoding")
    if not re.fullmatch(r"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END SSH SIGNATURE-----\n", signature):
        raise VerificationError("Non-canonical SSH signature armor")
    with tempfile.TemporaryDirectory() as folder:
        sigfile = Path(folder) / "signature"
        sigfile.write_bytes(signature.encode("ascii"))
        sshsig(["verify", "-f", str(signers), "-I", policy["signer"], "-n", NAMESPACE, "-s", str(sigfile)],
               project.json_bytes(statement))
    if not isinstance(statement, dict) or "verdict" not in statement:
        raise VerificationError("Missing final verdict")
    if (not isinstance(planned, dict) or planned.get("policy") != digest(policy)
            or statement.get("plan") != digest(planned) or statement.get("challenge") != challenge(nonce)):
        raise VerificationError("Evidence disagrees with external expectations")
    validate_schema("statement", statement)
    verdict = evaluate(statement, policy, planned)
    if statement["verdict"] != verdict:
        raise VerificationError("Evidence disagrees with external expectations")
    current = int(time.time()) if now is None else now
    if type(current) is not int or not statement["finished"] <= current <= statement["started"] + policy["max_age"]:
        raise VerificationError("Evidence outside approved freshness window")
    return {"authentic": True, "verdict": verdict, "accepted": verdict == "passed",
            "plan": statement["plan"], "challenge": nonce, "checks_observed": len(statement["checks"])}


def publish(directory, bundle, filename="evidence.json"):
    raw = project.json_bytes(bundle)
    if len(raw) > LIMIT:
        raise VerificationError("Evidence exceeds size limit")
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        if os.name == "nt":
            os.rename(temp, directory / filename)
        else:
            os.link(temp, directory / filename)
        fsync_dir(directory)
    finally:
        temp.unlink(missing_ok=True)
