# Release gates and verification plan

Normative: no phase is complete merely because files exist. A gate must be backed by executed evidence at the exact reviewed snapshot. Required failures, blocked checks, unavailable infrastructure and missing evidence are not passes. The owner or an externally delegated policy authority must authorize security and gate changes independently of the implementer. Document deviations and residual risk. No agent can approve its own gate changes. No automatic merge or release in Phase 1A.

Apply [agent review and release authority](agent-review.md) to distinguish technical review from authorization. A separate agent can perform the technical review for a solo maintainer. Preserve any explicit human approval and provider requirements. A change to these documents cannot authorize its own adoption.

## Phase 1A acceptance

| ID | Requirement | Evidence |
| --- | --- | --- |
| A1 | Six strict versioned manifest domains, explicit unknown/inferred/stale/NA | Schema metaschema check, valid incomplete and service examples, negative schema tests |
| A2 | Safe bounded YAML and portable lexical paths | Duplicate/unsafe tag/alias/depth/size/path tests |
| A3 | Referential integrity, no service cycles, required profiles and budget consistency | Cross-domain negative tests |
| A4 | Distinct validity/readiness/authorization | Operation-specific readiness tests including unknown policy and overlapping paths; authorized always false |
| A5 | Deterministic structured README preserving user prose | Render/merge idempotence, marker-injection and malformed marker tests |
| A6 | Migration preserves prototype input; inferred only, no writes | Legacy proposal, source digest, invalid inputs and CLI no-mutation tests |
| A7 | Normative architecture, threat register, ADR, release criteria | Independent human review of specifications; explicit trust boundaries and residual risks |
| A8 | Cross-platform reference tests | Real CI matrix: Windows/Linux/macOS x Python 3.10/3.12; statement coverage >=90%, branch coverage >=85% for reference validator separately; no skipped mandatory cases |
| A9 | Reuse mature components | JSON Schema/PyYAML/jsonschema/coverage; dependency review, no custom runtime/crypto |
| A10 | Phase 1A not mistaken for an enforcement product | Reference CLI read-only; later controls explicitly unimplemented; PR review and final CI evidence |

## Later phase gates (not achieved here)

1B: installable CLI; migration rollback and atomic writes; no normal discovery when manifest valid; drift/provenance; exact version resolution and real npm, pnpm, Yarn Classic/modern fixtures across supported OS/runtime combinations; Python package adapters; documented matrix and unsupported-version rejection; reviewed dependency lock strategy.
1C: default-deny sandbox, isolated identity, no host socket/home/credentials, memory/CPU/PID/disk/log/network caps, OS/job workload cleanup, timeout/cancel/restart tests including grandchildren and concurrent runs. No unrestricted fallback. Stronger isolation for hostile workloads.
1D: Docker/Compose, PostgreSQL, Redis, SQLite, Supabase, HTTP mock adapters with readiness, migration, seed, isolated credentials, collision/cleanup/failure tests and local/CI parity. Supported combinations run actual services; missing infrastructure blocks. Other services follow tested adapters.
1E: externally approved protected policies/tests, exact snapshot identity, signed evidence with existing attestation tech, stale/mismatched/forged evidence rejection, no secrets in logs, protected CI, adversarial tests against gate tampering. Signature does not establish assertion correctness.
1F: separate implementer/reviewer sessions, deterministic persisted orchestration, bounded revisions/resources, snapshot-bound invalidation, read-only reviewer, malformed result rejection; supervised/selective/autonomous modes tested against external policy, including no per-task human approval on preauthorized autonomous tasks and rejection of self-escalation; independently labeled >=50 patch benchmark, 100% detection of seeded critical defects, >=90% blocking-defect recall, <=10% false blocking rate, 100% valid accepted structured results and zero unauthorized mutations or uncontrolled loops. Report repeated results and uncertainty; these are benchmark targets, not general guarantees.
1G: pilot representative real Python/TypeScript/service projects; measure onboarding effort, defects, review accuracy, flakiness, cost, latency and cleanup compared to baseline; no production credentials without explicit policy.

## Universal definition of done

Trace requirements to tests; capture baseline failures and regression checks; independently review code and evidence; exercise normal, boundary, failure and adversarial paths as applicable. Deterministic control-plane modules target >=90% statement and >=85% branch coverage, with explicit positive/negative critical decision cases. Coverage is not correctness; add property/state/mutation tests for critical invariants as relevant. Keep dependencies pinned/reviewed, provider logic behind adapters, secrets out of source and logs, compatibility claims bounded by real tests, and documentation synchronized. Require a protected policy-controlled merge gate before production claims. Phase 1A CI runs candidate-owned contracts and is development evidence, not the trusted independent verifier planned in 1E.

### Phase 1B+ harness foundation (before 1C)

Versioned provider-independent contract, external profile registry, capability negotiation and hard/soft budget distinction, structured role outputs, fresh-session ledger, generic ACP v1 mapping over an injected SDK connection, reusable conformance tests and read-only CLI inspection. No live provider invocation, SDK transport installation, paid API calls or credential handling. Actual provider conformance, supervisor controls and independent review orchestration remain later gates. The v1 prototype interface is preserved, not silently promoted to v2. Quick and integration CI obey the free-only policy; full certification remains release-only.

### Phase 1C implementation candidate

See [sandbox specification](phase-1c.md) for the offline Linux backend, operator grant, bounded byte transport and exact acceptance/remaining limitations. Real Docker fixture evidence is required; unit doubles alone are insufficient. A local container is not the stronger hostile-workload backend. No provider calls or paid infrastructure.

### Phase 1D initial provisioning candidate

See [Phase 1D](phase-1d.md). Offline co-located PostgreSQL, Redis, SQLite and HTTP fixtures use the existing sandbox, approved image and digest-bound plan. Real service integration evidence is required. General Docker/Compose/Supabase, all package managers and protected evidence remain distinct outstanding gates.

### Phase 1D+ ICM-first context

See [ICM integration](icm.md). Preserve typed execution semantics, migrate existing declarations with a digest-bound transaction, keep user source layout and root AGENTS.md intact. Context packages are role-scoped, hash-bound and non-authorizing. Actual fresh-agent walk tests, harness context delivery and protected evidence remain later gates.

## Phase 1E verification

Record each outcome at the reviewed revision. Missing evidence keeps the release blocked.

| ID | Required evidence |
| --- | --- |
| E1 | Externally approved policy, grant, controller, image and runtime identities plus the exact source selection and candidate binding. |
| E2 | Protected observations and signed receipt checks covering success, failure, absent or contradictory observations, tampering, resource limits, credential isolation, cancellation and cleanup. |
| E3 | Durable issuance and single redemption on the deployed store, verified signer rotation and revocation, freshness, interruption recovery and rollback controls. |
| E4 | Fresh independent review of code and evidence with enforced read-only access, externally recorded results and separate authorization of trust changes. |
| E5 | Effective target protection, restricted bypass and an independent required publisher. Demonstrate allowed and denied outcomes including revision changes, wrong publisher, stale evidence and absent review. |
| E6 | Exact-revision development and backend qualification under the existing coverage and compatibility requirements. Distinguish candidate-controlled CI from the authority's decision. |


See [trusted verification and evidence](phase-1e.md) for independently approved policy, signed receipts, protected CI deployment, qualification and outstanding release authority controls.
