"""Relying-party records on a private, persistent Linux filesystem."""
import re
import secrets
import time

from . import verification_evidence as evidence
from .environment_contract import digest
from .harness_contract import require_digest


def binding(rules, candidate, approved):
    if not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", candidate):
        raise evidence.VerificationError("Expected a full candidate commit")
    return {"version": 1, "candidate": candidate, "policy": digest(rules),
            "project": rules["project"], "plan": require_digest(approved)}


def issue(ledger, scope):
    nonce = secrets.token_hex(32)
    ticket = {**scope, "challenge": nonce, "issued": int(time.time())}
    evidence.publish(ledger, ticket, "issued-" + nonce + ".json")
    return {**ticket, "authorized": False}


def decide(ledger, scope, rules, nonce, package, signers):
    """Make verification and redemption a single immutable decision per ticket."""
    from .verification import fields
    nonce = evidence.challenge(nonce)
    ticket = evidence.load(ledger / ("issued-" + nonce + ".json"))
    fields(ticket, "version candidate project policy plan challenge issued")
    issued = ticket["issued"]
    if (type(issued) is not int or issued < 0 or type(ticket["version"]) is not int
            or ticket != {**scope, "challenge": nonce, "issued": issued}):
        raise evidence.VerificationError("Challenge differs from issued approval")
    fields(package, "plan attestation")
    planned = package["plan"]
    if digest(planned) != scope["plan"]:
        raise evidence.VerificationError("Plan differs from operator approval")
    result = evidence.verify(package["attestation"], planned, rules, nonce, signers)
    if (planned["baseline"] != scope["candidate"]
            or any(status != "unchanged" for status in planned["working_inputs"].values())):
        raise evidence.VerificationError("Release requires committed candidate inputs")
    statement = package["attestation"]["statement"]
    decided = int(time.time())
    if not issued <= statement["started"] <= statement["finished"] <= decided <= issued + rules["max_age"]:
        raise evidence.VerificationError("Evidence outside issued challenge lifetime")
    decision = {**ticket, **result, "decided": decided, "signer": rules["signer"],
                "snapshot": planned["snapshot"], "evidence_sha256": digest(package)}
    # A single atomic create stores both the decision and the signed envelope.
    # An authentic failure is terminal too. Invalid input earns no decision.
    evidence.publish(ledger, {"decision": decision, "package": package}, nonce + ".json")
    return {**decision, "consumed": True}
