"""Operator-facing verification entry points."""
from pathlib import Path

from contracts import res
from . import project, sandbox, sandbox_policy, verification
from . import verification_evidence as evidence
from .environment_contract import digest
from .harness_contract import require_digest
from .transactions import fsync_dir


def arguments(sub):
    commands = sub.add_parser("verification", help="Protected verification and signed evidence").add_subparsers(
        dest="operation", required=True)
    for name in ("plan", "run", "check"):
        p = commands.add_parser(name)
        p.add_argument("--policy", type=Path, required=True)
        if name in ("plan", "run"):
            p.add_argument("--grant", type=Path, required=True)
            p.add_argument("--context", type=Path)
        if name in ("run", "check"):
            p.add_argument("--approved-plan", required=True)
            p.add_argument("--challenge", required=True)
            p.add_argument("--allowed-signers", type=Path, required=True)
        if name == "run":
            p.add_argument("--state", type=Path, required=True)
            p.add_argument("--signing-key", type=Path, required=True)
            p.add_argument("--apply", action="store_true", required=True)
        if name == "check":
            p.add_argument("--evidence", type=Path, required=True)


def dispatch(root, args):
    root = project.root_path(root)

    def external(path):
        return sandbox_policy.external_path(path, root)

    rules = verification.policy(evidence.load(external(args.policy)))
    if args.operation != "plan":
        expected = require_digest(args.approved_plan)
        nonce = evidence.challenge(args.challenge)
        signers = external(args.allowed_signers)

    def check(package):
        verification.fields(package, "plan attestation")
        if digest(package["plan"]) != expected:
            raise res.ContractError("Plan differs from operator approval")
        return evidence.verify(package["attestation"], package["plan"], rules, nonce, signers)

    if args.operation == "check":
        return check(evidence.load(args.evidence))
    grant = sandbox_policy.load(args.grant, root)
    planned = verification.plan(root, rules, grant, args.context)
    if args.operation == "plan":
        return {"plan": planned, "plan_sha256": digest(planned), "authorized": False}
    if digest(planned) != expected:
        raise res.ContractError("Plan differs from operator approval")
    key = external(args.signing_key)
    state = sandbox.init_state(root, args.state)
    directory = state / ("verification-" + nonce)
    directory.mkdir(mode=0o700)
    fsync_dir(state)
    statement = verification.execute(root, state, grant, rules, planned, nonce)
    package = {"plan": planned, "attestation": evidence.sign(statement, key)}
    check(package)
    evidence.publish(directory, package)
    path = directory / "evidence.json"
    return {**check(evidence.load(path)), "evidence": str(path)}
