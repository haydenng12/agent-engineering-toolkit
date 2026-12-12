"""Offline SSHSIG verification and bounded, canonical evidence artifacts."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from contracts import res
from . import project
from .environment_contract import digest
from .harness_contract import require_digest
from .transactions import fsync_dir

LIMIT = 2 * 1024 * 1024
NAMESPACE = "aet.verification.v1"
SUCCESS = {"bound": True, "closed": True, "outcome": "completed", "exit": 0, "startup_error": False}


def load(path):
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
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)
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
    fields(value, "bound closed outcome exit startup_error")
    if any(type(value[k]) is not bool for k in ("bound", "closed", "startup_error")):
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
    if not value["bound"] or not value["closed"] or value["startup_error"]:
        return "blocked"
    return {"completed": "passed", "failed": "failed"}.get(status, "blocked")


def evaluate(statement, policy):
    from .verification import fields
    fields(statement, "version plan challenge started finished provision checks" +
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
    verdict = evaluate(statement, policy)
    if (planned.get("policy") != digest(policy) or statement["plan"] != digest(planned)
            or statement["challenge"] != challenge(nonce) or statement["verdict"] != verdict):
        raise res.ContractError("Evidence disagrees with external expectations")
    current = int(time.time()) if now is None else now
    if not statement["finished"] <= current <= statement["started"] + policy["max_age"]:
        raise res.ContractError("Evidence outside approved freshness window")
    return {"authentic": True, "verdict": verdict, "accepted": verdict == "passed",
            "plan": statement["plan"], "challenge": nonce, "checks_observed": len(statement["checks"])}


def publish(directory, bundle):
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
            os.rename(temp, directory / "evidence.json")
        else:
            os.link(temp, directory / "evidence.json")
        fsync_dir(directory)
    finally:
        temp.unlink(missing_ok=True)
