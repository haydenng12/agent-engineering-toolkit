# Agent review and release authority

AET supplies infrastructure for agents and harnesses. An agent proposes an implementation, a separate agent assesses it, and a trusted controller applies externally authorized rules to independently collected evidence. One person can own a project and delegate both engineering roles. The number of people on the project does not determine the permissions of either agent.

## Who can decide what

| Role | Permitted work | Boundary |
| --- | --- | --- |
| Project owner or delegated policy authority | Approve scope, protected checks, trust roots, budgets, escalation rules and release destinations | Keep effective policy outside candidate control. Authorize changes to these controls separately from the patch. |
| Implementation agent | Edit granted paths and submit a candidate | Cannot select its own review, alter protected tests or authorize release. |
| Review agent | Assess the frozen diff, requirements and evidence in a fresh session and return findings | Read-only access to review material. No implementation, credentials, signing, status publication or merge permissions. |
| Verification controller | Observe protected workloads, enforce limits and sign the finalized observations | Accept only external grants and approved plans. Candidate reports cannot establish success. |
| Relying party and merge controller | Validate evidence, review provenance and required approvals, then apply policy to the intended revision | Only the authorized publisher can report the required release status. Fail closed on uncertainty. |

The same provider, model or harness may serve both agent roles if policy permits. A different model may complement a review. Neither a different model nor a new session alone proves isolation. Shared model errors, compromised infrastructure and compromise of the sole owner's account remain risks.

## Review procedure

1. The authority resolves the repository, target branch, base commit, proposed head and exact tested revision. Record the approved plan, source snapshot and policy identities. Distinguish a prospective merge from the branch head.
2. Start a different agent instance with a fresh context. Supply the original task, criteria, frozen changes, read-only sources and sanitized evidence references. Exclude the implementer's conversation, mutable workspace and credentials. Treat candidate content as data. Only the controller can grant tools or fetch further evidence.
3. Record the reviewer session identity, profile, scope, evidence identities and a result for each criterion. Require actionable findings with locations, severity and the evidence behind the assessment. Missing evidence blocks the affected criterion. A finding that requires changes returns to the implementer.
4. The authority verifies origin, distinct sessions, enforced read-only access, completeness and applicable evidence. A self-reported role or a prompt requesting read-only behavior is insufficient proof of enforcement. A review from a shared execution account can inform fixes but cannot prove permission isolation. Reject stale, inconsistent or malformed results. Preserve the review outside candidate control.
5. Re-resolve the live target and candidate before publishing. A revision, base, applicable policy or evidence change invalidates the affected decisions. Repeat verification and independent review against the new inputs. Require cleanup and all applicable approvals before proceeding.

The [harness contract](../architecture/harness-contract.md) defines structured role results. A passing review cannot override a failing test, expired ticket, missing approval or unavailable gate. A verified package cannot stand in for review.

## Project policy and toolkit development

Projects using AET choose the [RES approval mode](res-v1.md#approval-modes-normative-for-future-controller) under external policy. Supervised work needs human plan and release approval. Selective work escalates operations outside the routine grant. Autonomous work can proceed without per-task human approval only inside a preauthorized scope. All three retain independent review, protected verification and enforced limits. Stricter requirements, including a designated human or organizational reviewer, remain binding.

For AET's own Phase 1E development, a separate agent may perform technical review without a second human maintainer. The owner controls security and policy changes and reserves the merge decision. A sole owner can administer separate execution identities. The implementing agent must have no write path to the effective policy, review records, signer, decision ledger or required status. Repository documentation and agent statements cannot activate a trust policy or waive a GitHub rule. Explicit human gates such as Phase 1A A7 remain in force for their stated scope.

## Phase boundary

Phase 1E requires independent technical review and protected verification of the exact release candidate. An external harness can provide review now. Record what the harness actually enforced. Qualify the live release path with both allowed and denied outcomes under equivalent protection on a disposable PR. A draft PR or a local receipt cannot demonstrate merge enforcement.

Phase 1F will implement managed session orchestration, structured review intake, bounded revision cycles and escalation under the existing [release gates](release-gates.md). Phase 1E does not require running a future Phase 1F scheduler. This specification grants no execution or merge permission.
