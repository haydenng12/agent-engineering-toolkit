"""Operator-facing verification entry points."""
from pathlib import Path
import os
import stat
from tempfile import TemporaryDirectory

from . import project, sandbox, sandbox_policy, verification
from . import verification_evidence as evidence
from .environment_contract import digest
from .harness_contract import require_digest
from .transactions import fsync_dir


def trusted_parent(root, path):
    path = sandbox_policy.external_path(path, root)
    if os.name == "posix":
        for parent in reversed(path.parents):
            if not parent.exists():
                continue
            info = parent.stat()
            sticky_tmp = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not sticky_tmp):
                raise evidence.VerificationError("Unsafe operator directory ancestry")
    return path


def trusted_file(root, path, private=False):
    path = trusted_parent(root, path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise evidence.VerificationError("Operator input must be a regular file with a single hard link")
    if os.name == "posix":
        owners = (0, os.getuid())
        if info.st_uid not in owners or info.st_mode & (0o077 if private else 0o022):
            raise evidence.VerificationError("Unsafe operator file permissions")
    return path


def arguments(sub):
    commands = sub.add_parser("verification", help="Protected verification and signed evidence").add_subparsers(
        dest="operation", required=True)
    for name in ("policy", "plan", "run", "check"):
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
            p.add_argument("--export-dir", type=Path, help="Publish verified content-addressed evidence to this directory")
            p.add_argument("--stage-dir", type=Path, help="Publish an immutable verified ICM stage handoff under this directory")
            p.add_argument("--consume-in", type=Path, help="Atomically redeem a passing challenge in a private gate ledger")


def dispatch(root, args):
    root = project.root_path(root)

    def private_state(path):
        directory = sandbox.init_state(root, trusted_parent(root, path))
        return trusted_parent(root, directory)

    rules = verification.policy(evidence.load(trusted_file(root, args.policy)))
    if args.operation == "policy":
        return {"valid": True, "authorized": False, "policy": digest(rules), "suite": digest(rules["checks"])}
    if args.operation != "plan":
        expected = require_digest(args.approved_plan)
        nonce = evidence.challenge(args.challenge)
        signers = trusted_file(root, args.allowed_signers)

    def check(package):
        verification.fields(package, "plan attestation")
        if digest(package["plan"]) != expected:
            raise evidence.VerificationError("Plan differs from operator approval")
        return evidence.verify(package["attestation"], package["plan"], rules, nonce, signers)

    if args.operation == "check":
        package = evidence.load(args.evidence)
        result = check(package)
        identity = digest(package)
        result.update(evidence_sha256=identity, project=rules["project"], verifier_stage=rules["stage"])
        if args.export_dir:
            directory = sandbox_policy.external_path(args.export_dir, root)
            filename = "sha256-" + identity[7:] + ".json"
            try:
                evidence.publish(directory, package, filename)
            except FileExistsError:
                if digest(evidence.load(directory / filename)) != identity:
                    raise evidence.VerificationError("Conflicting evidence in export store")
            result["export"] = str(directory / filename)
        if args.stage_dir:
            if rules["stage"] is None:
                raise evidence.VerificationError("Verified ICM summary requires a context-bound verifier stage")
            store = private_state(args.stage_dir)
            target = store / (rules["stage"] + "-" + identity[7:])
            # Publish the pair together. Consumers must still check the envelope
            # with their own approved plan, challenge, clock and signer trust.
            with TemporaryDirectory(dir=store) as temp:
                prepared = Path(temp) / "stage"
                prepared.mkdir(mode=0o700)
                evidence.publish(prepared, package)
                summary = (f"# Verified {rules['stage']} result\n\n"
                           f"Project {rules['project']}\n\nVerdict {result['verdict']}\n\n"
                           f"Observed checks {result['checks_observed']}\n\n"
                           f"Approved plan {expected}\n\nEvidence {identity}\n")
                project.atomic_write(prepared / "check.md", summary.encode())
                fsync_dir(prepared)
                prepared.rename(target)
                fsync_dir(store)
            result["stage_directory"] = str(target)
        if args.consume_in and result["accepted"]:
            ledger = private_state(args.consume_in)
            evidence.publish(ledger, {"challenge": nonce, "evidence": identity}, nonce + ".json")
            result["consumed"] = True
        return result
    grant = sandbox_policy.load(trusted_file(root, args.grant), root)
    planned = verification.plan(root, rules, grant, args.context)
    if args.operation == "plan":
        return {"plan": planned, "plan_sha256": digest(planned), "authorized": False}
    if digest(planned) != expected:
        raise evidence.VerificationError("Plan differs from operator approval")
    key = trusted_file(root, args.signing_key, private=True)
    state = private_state(args.state)
    directory = state / ("verification-" + nonce)
    directory.mkdir(mode=0o700)
    fsync_dir(state)
    statement = verification.execute(root, state, grant, rules, planned, nonce)
    if digest(verification.plan(root, rules, grant, args.context)) != expected:
        raise evidence.VerificationError("Approved inputs changed during execution")
    package = {"plan": planned, "attestation": evidence.sign(statement, key)}
    check(package)
    evidence.publish(directory, package)
    path = directory / "evidence.json"
    return {**check(evidence.load(path)), "evidence": str(path)}
