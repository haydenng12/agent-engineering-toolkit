# Threat model — proposed RES v1

Scope: local/CI AI-assisted engineering, including untrusted repository content, dependencies, agents and generated code. This phase documents security requirements; it does not implement isolation. Treat any project command as arbitrary code. Trust host OS/hypervisor, approved toolkit distribution, external policy authority, and configured signer/CI identity. Host administrator or compromised kernel can defeat local controls; high-risk/hostile workloads require a stronger VM-backed backend and independent review.

## Assets and principals

Assets: source code, user files, production data, credentials, model budgets, protected tests, policies, CI identity, evidence and signing keys. Principals: maintainer, trusted controller, implementation agent, candidate process, verifier workload, external evidence authority, reviewer, CI provider and service adapters. No role inherits the host user's unrestricted access. Repository content, test logs, agent outputs, external documents and tool output are untrusted input (including prompt injection).

## Threat register

| ID | Threat | Required mitigation | Mandatory negative acceptance case | Phase |
| --- | --- | --- | --- | --- |
| T01 | Manifest injection/unsafe YAML | Safe parser, bounded input, strict schema, no evaluation | Duplicate keys, tags, aliases, depth and malformed types rejected | 1A |
| T02 | Path escape / symlink race | Portable lexical paths; real-path containment and isolated mounts | ../, absolute, symlink and race cannot read/write host | 1A lexical; 1C runtime |
| T03 | Self-granted policy | External authority, deny wins, protected configuration | Candidate changes policy to permit host access; denied | 1C/1E |
| T04 | Host secret theft | Explicit env allowlist, broker, no home/socket mounts, separate identity | Probe host files, credentials, Docker socket and metadata; denied | 1C |
| T05 | Network exfiltration | Default deny, isolated networks, mediated provider/install egress, DNS/redirect enforcement | Attempt unauthorized host, private address and redirect | 1C |
| T06 | Resource exhaustion/orphan | Hard workload budgets and supervisor-owned cleanup | Spawn descendants, ignore signals, flood output, cancel/restart | 1C |
| T07 | Production data mutation | Per-run disposable services; external-test accounts explicit, network/credential isolation | Inject production URL or host credentials; no connection | 1D |
| T08 | Cross-run leakage | Separate IDs, workspaces, networks, volumes and scoped credentials | Concurrent run attempts to access another run | 1C/1D |
| T09 | Dependency execution/supply chain | Pinned toolchains, lockfiles, reviewed sources, sandbox package scripts | Tampered lockfile, malicious lifecycle script | 1B/1C |
| T10 | Test/gate weakening | External protected test baseline, gate-change approval, independent diff review | Candidate removes test or changes workflow to fake green | 1E |
| T11 | Evidence fabrication/replay | Controller records results, signed attestation bound to exact snapshot, identity and policy | Modify report, reuse on different tree or wrong signer | 1E |
| T12 | Hidden test exposure | Keep confidential assertions out of candidate address space, redact findings | Candidate enumerates hidden tests or signing keys | 1E |
| T13 | Prompt injection/reviewer manipulation | Fresh session, untrusted input labeling, read-only tools, schema outputs, deterministic approval | Malicious diff instructs reviewer to approve or mutate | 1F |
| T14 | Budget abuse / false review | External usage accounting, bounded loops, evidence-linked verdict, independent evals | Reviewer malformed result, exhausted budget, self-review | 1F |
| T15 | Secrets in logs | Minimal arguments, redaction and bounded retention, no secret values in reports | Seed canary secrets; reject leak | 1C/1E |
| T16 | Privileged CI on candidate code | Read-only PR CI, trusted verification workflow/runner, no candidate write token | Candidate tries changing required workflow or extracting token | 1D/1E |
| T17 | Stale/misleading documentation | Deterministic generated section and drift checks | Invalid/missing manifest and marker injection blocked | 1A/1B |
| T18 | Invalid service/check dependencies | Referential integrity and fail-closed readiness | Unknown dependency, cycles, missing security fields blocked | 1A |

## Residual risk and prohibited claims

Container isolation shares a kernel; no claim of absolute security. Process groups alone do not contain deliberately escaping processes. Redaction cannot guarantee absence of secrets in arbitrary output: prevent access first. A compromised trusted signer can sign bad evidence; a signature is not proof of meaningful tests. External APIs cannot be generically identified as safe by URL string alone; use approved endpoints/credentials and network enforcement. A model reviewer is probabilistic and cannot guarantee defect detection. Unknowns in a manifest are not permission. Never silently relax security or skip required checks. A backend is unsupported until its enforcement tests pass in the advertised environment.

T19 — Approval-mode escalation: candidate or task requests autonomous mode against supervised external policy. Required mitigation: enforce stricter externally approved scope/mode, deny self-granted authority, bind decision to snapshot and audit it. Mandatory Phase 1F cases: autonomous preauthorized task completes without human interaction; out-of-scope merge/release, policy changes and mode escalation are blocked; independent review and trusted evidence remain required in every mode.

### Phase 1C implementation scope

Offline Docker candidate addresses restricted local mounts, no inherited host credentials, no external IP egress, cgroup limits, bounded streams and restart cleanup for selected Linux workloads. Residual risks: shared kernel, approved-image trust, source selection (not a secret scanner), hostile host writers, unavailable daemon, simultaneous controller/watchdog loss or pre-start creation ambiguity, aggregate concurrency, stronger isolation and provider-broker egress. No signed evidence, hidden-test trust or production certification yet. See phase-1c.md.

### Reviewer independence

Under [agent review and release authority](../specifications/agent-review.md), an external harness may supply Phase 1E review. Require proof of a distinct session and read-only permissions before counting it toward release. A shared account, inherited write tools, candidate-authored review records or unverified session claims cannot establish that boundary. The owner remains a trusted administrator. Single-account compromise and correlated reviewer errors are residual risks. Phase 1F owns automated enforcement of T13 and T14 within AET.

### Verification authority

The [Phase 1E verification specification](../specifications/phase-1e.md) defines the candidate, operator, signer and relying-party boundaries for threats T03, T10–T12, T15 and T16. Approving a weak oracle, compromising the host or controller, disclosing a predictable confidential response, trusting a stale plan, or rolling back a replay ledger can invalidate a decision. Require externally administered merge enforcement and independent review before deployment.
