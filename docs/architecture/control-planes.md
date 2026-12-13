# Architecture and interface contracts

## Principles

Deterministic code owns authorization, routing, validation, deadlines and final gates. Models interpret requirements and review ambiguous quality. Provider code stays in adapters; reuse established libraries and runtimes. No subsystem is allowed to authorize itself. All contracts are versioned; unknown versions block.

[Agent review and release authority](../specifications/agent-review.md) defines how a solo owner can delegate implementation and review to separate agents. AET enforces permissions outside the harness. A harness-internal subagent with inherited write privileges cannot serve as a protected reviewer.

## Trust boundaries

- Trusted controller: installed separately from candidate checkout; reads approved policies, owns run ID, budgets, snapshot identity, scheduler and cleanup. Candidate code cannot modify it or its storage.
- Untrusted execution: implementation agent and all project/dependency code, including tests and package installation scripts. Isolated temporary workspace, scoped model broker, no host credentials, no Docker socket, non-root, restricted resources and network.
- Verification workload: executes candidate code in a fresh isolated environment, receives only necessary protected checks. Its process output is untrusted input to the controller. Protected assertions that need secrecy must execute outside the candidate process/address space; mounting hidden tests into readable candidate space is not secret.
- Trusted verifier/evidence authority: external to both workloads; observes process status and protected external test outcomes, computes artifact and snapshot digests, records limitations, signs only after verifying required checks and cleanup. Signing keys never enter workloads.
- Reviewer: separate fresh model session, read-only snapshot, original requirements, protected policy and sanitized evidence; no implementation permissions, hidden credentials or signing authority. Review result is advice until validated by deterministic gate.
- Human maintainer: sets the external approval policy and authorizes policy changes outside the implementation agent; may preauthorize routine merges/releases. GitHub required checks and protected workflows must be configured by maintainers; the candidate branch cannot be trusted to define its own gate.

## Interfaces (normative behavior, not implemented)

| Interface | Inputs | Outputs and obligations |
| --- | --- | --- |
| Manifest engine | Six manifest documents | Validated bundle, structured diagnostics, planning blockers; no execution |
| Policy engine | Approved external policy, requested manifest, operation, identity | Effective least-privilege capability set or deny; no implicit escalation |
| Snapshot service | Exact Git tree or clean materialized source | Immutable snapshot ID, digest, dirty-state policy; reject ambiguity |
| Supervisor | Approved execution plan, sandbox handle, budgets | Observed exit status, timeout/cancel distinction, cleanup outcome; no orphan workload |
| Runtime/package adapter | Resolved version, lockfile, approved commands | Installation and invocation plan; unsupported versions blocked |
| Service adapter | Resolved service declaration, isolated network | Provision, health, initialize, typed connection outputs, reset, diagnostics, teardown; idempotent cleanup |
| Sandbox adapter | Effective policy, snapshot, scoped credentials | Enforced workload handle or fail closed; never fall back to host |
| Evidence authority | Trusted observations, policy/snapshot/test identities | Versioned attestation, signed by established provider outside workload |
| Agent adapter | Task, role, approved context, limits | Fresh session ID, structured result, resource usage or explicit failure |
| Review gate | Requirements, snapshot ID, trusted evidence, fresh review | Accept/revise/escalate; never accepts mismatched snapshots |
| CI adapter | Reviewed environment and verification contract | Reproducible generated workflow; no arbitrary privileged runner |

Core contracts must not import provider implementations. Adapters depend on contracts, composition root wires implementations. A future architecture test must enforce this rule.

## Lifecycle and state

Created -> planning -> approval (where required) -> isolated implementation -> snapshot -> deterministic verification -> independent review -> ready for policy-controlled PR approval. Failures may lead to bounded revision, blocked, timed out, cancelled, or failed. Each revision creates a new snapshot and invalidates prior evidence and review. Terminal outcome includes cleanup state. Recovery must use durable run state and idempotent teardown. No merge/release on incomplete verification, cleanup failure, stale evidence, or missing approval required by effective external policy.

## Evidence and trust

Use existing in-toto/DSSE attestation and signing tools (e.g. Sigstore/Cosign or organization-managed keys); do not invent crypto or trust roots. Verify expected signer identity, audience, subject digest, policy/test/toolchain identity, expiry and replay constraints. GitHub integration must not rely on a candidate-controlled workflow for privileged signing or required checks. Never run untrusted code under pull_request_target with write credentials. Report exact snapshot, runtime/dependency/image digests, check commands (sanitized), test outcomes, statuses, errors, cleanup and artifact digests. Use controller-observed outcomes and protected black-box assertions; a test process can fabricate stdout or exit zero. Signatures establish provenance/integrity, not correctness of assertions. Phase 1E defines exact attestation predicate and replay policy before production use.

## Failure semantics

passed, failed, blocked, timed_out, cancelled, errored, not_applicable are distinct. Only observed required passes under the expected policy count toward approval. Not_applicable requires prior approved applicability; it cannot be set by implementer to bypass required checks. No missing service/adapter or skipped test is success. Unknown policy information blocks dependent work.

## Harness integration

The [harness adapter contract](harness-contract.md) refines the Agent adapter interface. Reuse mature harnesses for internal agent behavior; externally enforce workspace, permissions, budgets and independent sessions. No provider result can authorize a merge or substitute for trusted verification.

## Harness-first refinement (1B+)

The [AET v2 harness contract](harness-contract.md) is the composition boundary. AET controls workflows, not reasoning loops. ACP is the standard communication adapter, MCP is a separate controlled tool interface. The trusted supervisor provides the connection/workspace; no adapter self-certifies isolation, authorization or budget enforcement. External IDE-launched sessions cannot be retrospectively certified as managed.

## Initial sandbox backend (1C)

The offline Linux Docker adapter and supervisor are described in [Phase 1C](../specifications/phase-1c.md). Operator grants remain external to candidate manifests. The supervisor stages approved source, validates daemon/container settings, controls process I/O and teardown, and supplies a bounded duplex transport for future harness SDK integration. Stronger backend, trusted provider broker and workload export are separate interfaces, not implicit fallbacks.
