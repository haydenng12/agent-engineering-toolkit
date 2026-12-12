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
from . import project
from .environment_contract import digest
from .harness_contract import require_digest
from .transactions import fsync_dir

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
        raise res.ContractError("Invalid protected " + name + " schema")


def load(path):
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise res.ContractError("Evidence input must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise res.ContractError("Verification input exceeds size limit")

    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise res.ContractError("Duplicate verification field")
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
        pending = [(value, 0)]
        while pending:
            item, depth = pending.pop()
            if depth > 48:
                raise res.ContractError("Verification JSON exceeds depth limit")
            if isinstance(item, (dict, list)):
                pending.extend((child, depth + 1) for child in (item.values() if isinstance(item, dict) else item))
        return value
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise res.ContractError("Invalid verification JSON") from None


def invalid(_):
    raise res.ContractError("Non-finite JSON number")


def challenge(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32,64}", value):
        raise res.ContractError("Expected a fresh operator challenge of 16 to 32 bytes in hex")
    return value


def process(value):
    from .verification import fields
    fields(value, "bound closed outcome exit startup_error credential_canary")
    if any(type(value[k]) is not bool for k in ("bound", "closed", "startup_error", "credential_canary")):
        raise res.ContractError("Invalid controller observation")
    code = value["exit"]
    if code is not None and (type(code) is not int or not 0 <= code <= 255):
        raise res.ContractError("Invalid observed exit code")
    status = value["outcome"]
    if status not in ("completed", "failed", "error", "blocked", "oom", "timed_out", "cancelled",
                      "output_limit", "watchdog_failed", "service_failed"):
        raise res.ContractError("Unknown process outcome")
    if (status == "completed" and code != 0) or (status == "failed" and code in (0, None)):
        raise res.ContractError("Contradictory exit status")
    if not value["bound"] or not value["closed"] or value["startup_error"] or value["credential_canary"]:
        return "blocked"
    return {"completed": "passed", "failed": "failed"}.get(status, "blocked")


def evaluate(statement, policy, planned):
    from .verification import fields
    fields(statement, "version plan challenge started finished provision checks receipts" +
           (" verdict" if "verdict" in statement else ""))
    if type(statement["version"]) is not int or statement["version"] != 1:
        raise res.ContractError("Unsupported evidence version")
    require_digest(statement["plan"])
    challenge(statement["challenge"])
    if any(type(statement[k]) is not int for k in ("started", "finished")) or not 0 <= statement["started"] <= statement["finished"]:
        raise res.ContractError("Invalid evidence timestamps")
    provision = process(statement["provision"])
    checks = statement["checks"]
    if not isinstance(checks, list) or len(checks) > len(policy["checks"]):
        raise res.ContractError("Invalid observed check set")
    receipts = statement["receipts"]
    if not isinstance(receipts, list) or len(receipts) != 1 + len(checks):
        raise res.ContractError("Missing or extra workload receipts")
    seen = set()
    for index, receipt in enumerate(receipts):
        fields(receipt, "run image runtime snapshot grant lock elapsed_ms")
        run = receipt["run"]
        if not isinstance(run, str) or not re.fullmatch(r"aet-[a-f0-9]{32}", run) or run in seen:
            raise res.ContractError("Invalid or reused workload receipt")
        seen.add(run)
        if type(receipt["elapsed_ms"]) is not int or receipt["elapsed_ms"] < 0:
            raise res.ContractError("Invalid observed duration")
        for field in ("image", "snapshot", "grant", "lock"):
            if receipt[field] is not None:
                require_digest(receipt[field])
        if receipt["runtime"] not in (None, "runsc"):
            raise res.ContractError("Unapproved runtime")
        if index:
            fields(checks[index-1], "definition process stdout_sha256")
        observation = statement["provision"] if index == 0 else checks[index-1]["process"]
        process(observation)
        if observation["bound"]:
            lock = planned["environment"]
            required = {"image": lock["images"][0]["image"], "runtime": "runsc", "snapshot": planned["snapshot"],
                        "grant": lock["grant_sha256"] if index == 0 else planned["grant"],
                        "lock": lock["lock_sha256"] if index == 0 else None}
            if any(receipt[k] != v for k, v in required.items()):
                raise res.ContractError("Observed workload bindings disagree with approved plan")
    if provision != "passed":
        if checks:
            raise res.ContractError("Checks recorded after failed provisioning")
        return "blocked"
    verdict = "passed"
    for definition, result in zip(policy["checks"], checks):
        fields(result, "definition process stdout_sha256")
        if result["definition"] != digest(definition):
            raise res.ContractError("Protected check identity mismatch")
        observed = require_digest(result["stdout_sha256"])
        status = process(result["process"])
        if status == "blocked":
            verdict = "blocked"
        elif verdict != "blocked" and (status == "failed" or observed != definition["stdout_sha256"]):
            verdict = "failed"
    return verdict if len(checks) == len(policy["checks"]) else "blocked"


def sshsig(args, payload):
    if os.name == "nt":
        binary = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
    else:
        binary = shutil.which("ssh-keygen", path="/usr/bin:/bin")
    if not binary:
        raise res.ContractError("OpenSSH ssh-keygen unavailable")
    try:
        result = subprocess.run([binary, "-Y", *args], input=payload, capture_output=True,
                                env={k: os.environ[k] for k in ("SystemRoot", "PROGRAMDATA") if k in os.environ},
                                cwd=tempfile.gettempdir(), timeout=10, check=False)
    except subprocess.TimeoutExpired:
        raise res.ContractError("OpenSSH operation timed out") from None
    if result.returncode:
        raise res.ContractError("OpenSSH signature or signer authorization failed")
    return result.stdout


def sign(statement, key):
    return {"statement": statement, "signature": sshsig(["sign", "-q", "-n", NAMESPACE, "-f", str(key), "-"],
                                                         project.json_bytes(statement)).decode("ascii")}


def verify(bundle, planned, policy, nonce, signers, now=None):
    from .verification import fields
    fields(bundle, "statement signature")
    statement, signature = bundle["statement"], bundle["signature"]
    if not isinstance(signature, str) or not signature.isascii() or not 1 <= len(signature) <= 16384:
        raise res.ContractError("Invalid SSH signature encoding")
    with tempfile.TemporaryDirectory() as folder:
        sigfile = Path(folder) / "signature"
        sigfile.write_bytes(signature.encode("ascii"))
        sshsig(["verify", "-f", str(signers), "-I", policy["signer"], "-n", NAMESPACE, "-s", str(sigfile)],
               project.json_bytes(statement))
    if not isinstance(statement, dict) or "verdict" not in statement:
        raise res.ContractError("Missing final verdict")
    if (not isinstance(planned, dict) or planned.get("policy") != digest(policy)
            or statement.get("plan") != digest(planned) or statement.get("challenge") != challenge(nonce)):
        raise res.ContractError("Evidence disagrees with external expectations")
    validate_schema("statement", statement)
    verdict = evaluate(statement, policy, planned)
    if statement["verdict"] != verdict:
        raise res.ContractError("Evidence disagrees with external expectations")
    current = int(time.time()) if now is None else now
    if not statement["finished"] <= current <= statement["started"] + policy["max_age"]:
        raise res.ContractError("Evidence outside approved freshness window")
    return {"authentic": True, "verdict": verdict, "accepted": verdict == "passed",
            "plan": statement["plan"], "challenge": nonce, "checks_observed": len(statement["checks"])}


def publish(directory, bundle, filename="evidence.json"):
    raw = project.json_bytes(bundle)
    if len(raw) > LIMIT:
        raise res.ContractError("Evidence exceeds size limit")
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
