# RES v1 normative specification

Status: proposed. MUST/MUST NOT are normative; SHOULD indicates a justified default. Schema version is the integer 1. The manifest files are declarations, never permissions.

## Layout and source of truth

A managed repository MUST have .engineering/project.yaml, architecture.yaml, environment.yaml, verification.yaml, policy.yaml and review.yaml. README.md MUST have a single generated engineering-context section bounded by AET:RES:BEGIN and AET:RES:END HTML comments. Existing prose and AGENTS.md are user-owned; tooling MUST NOT overwrite them. Application layout is declared by component paths, not imposed. docs/requirements and docs/decisions are recommended locations; alternative paths MUST be declared. An agent MUST be able to load a single relevant domain, plus the cross-domain references it needs. The six-domain assembled bundle is the unit of validation.

The schema at schemas/res-v1.schema.json is normative for shape and types; contracts/res.py is the executable semantic reference. If they disagree, block and resolve through review; neither may silently override the other. Future implementations MUST pass the reference contract suite. Schema is distributed by a trusted toolkit installation, never loaded from an untrusted project. The project manifest is NOT the authoritative security policy; effective policy is the intersection of project requests and externally approved controller policy, with deny winning. An untrusted commit cannot change external approval, signer, protected suite, or policy.

## Syntax

UTF-8, one YAML document per file, JSON-compatible data model. Quote versions, dates and ambiguous scalars (PyYAML's YAML 1.1 scalar resolution applies); JSON syntax is a valid YAML subset. Reject duplicate/non-string mapping keys, custom tags, aliases, anchors, directives, non-JSON scalars, oversized inputs (>256 KiB per file), excessive token count (>50,000) and depth (>32). Never evaluate expressions, shell substitutions, or remote schema references during validation. Reject unknown fields and unsupported versions. No secrets or actual credentials in manifests; use opaque references only. No path traversal, absolute paths, drive-relative paths, backslashes, platform-invalid characters, reserved Windows names, or ambiguous segments. '.' denotes repository root. Runtime containment MUST additionally validate real paths/symlinks on each use; lexical checks are not isolation.

## Field knowledge

All field records share a single schema definition (knowledge_record). Every declared domain field MUST exist as {status, value, source, reason}. confirmed requires non-null typed value and a provenance reference; inferred/stale require typed value, source and reason; unknown requires null value and source and a reason; not_applicable requires null value and reason. Use confirmed empty arrays for verified absence; never equate unknown with empty. Confirmation is a declaration, not proof of identity or a trusted approval. A maintainer or trusted source must establish provenance during onboarding; controller validates authority independently. Staleness can be declared now; automatic drift/freshness detection belongs to 1B. Inferred or stale fields cannot satisfy mandatory planning requirements.

## Domains

| File | Responsibilities |
| --- | --- |
| project | Stable project ID, name, purpose, maintainers, requirements, deployment |
| architecture | Component IDs, relative paths, responsibilities, interfaces, ownership, allowed dependency edges, ADR references |
| environment | Runtime and package-manager version declarations, lockfiles, service dependency graph, setup/migration/seed commands, opaque secret references |
| verification | Named checks, argv, cwd, deadlines, kind, quick/full profiles, runtime/service references, protected external test-suite identity |
| policy | Sandbox class, default-deny outbound network requests, writable/protected paths, environment allowlist, resource budgets, production access prohibition, external approval/signing identity references |
| review | Implementer/reviewer adapters and models, separate-session requirement, approval mode |

IDs are unique within their collection and references must resolve within the bundle. An unknown target collection cannot establish a reference: defer the dependent field until resolved. Service dependency cycles are invalid. Architecture dependency edges are directed, deny by default when confirmed; self-edges are invalid. The controller must enforce actual imports later; declaring a dependency graph does not enforce it. Check profiles include full; quick checks may not depend on managed services. All declared checks in the chosen profile are required; no implicit skip. Commands are argv vectors, never shell snippets interpreted by the controller; package-manager scripts may execute code inside a sandbox. Runtime version declarations are requests; exact resolution, version validation, image digest pinning and lockfile verification are 1B/1D responsibilities. A service adapter owns default readiness/provisioning; null override is not a claim the service is healthy. External-test services are separately approved, never production. Compose, external-test and custom adapters require a declared configuration path. Custom adapters need a registered implementation or block. Service outputs may be bound to named environment variables (e.g. connection-url to DATABASE_URL); binding names must be unique across services, generated only by the controller from the adapter's isolated instance, and must not override protected controller variables. Adapter-specific output names, credential injection, approved external endpoints and collision with inherited variables are enforced in 1D, not inferred from manifest strings. Provision services before migration and seed; setup and exact stage ordering must be resolved by the controller's execution plan.

## Planning readiness and authorization

validate establishes structural and semantic validity. readiness(operation) separately identifies missing/inferred/stale required fields and unsafe policy overlap. docs requires valid bundle only. services requires identity/maintainers, environment and execution policy. verify additionally requires architecture and checks. review additionally requires requirements, both agents, fresh session and protected suite/signing identity. release additionally requires requirements, deployment and explicit approval mode. A deployment marked not_applicable blocks release but not verification. A protected path set must include .engineering, .github/workflows and AGENTS.md; writable roots must not overlap protected roots (case-insensitive comparison). No quick profile or Node manager declaration blocks verification planning. Budgets must be positive and command cap no greater than overall cap. No declared setup, seed, migration, readiness or verification timeout may exceed the policy command cap. All actual execution needs separate trusted authorization and enforced isolation. Reference readiness always returns authorized=false. Missing environment prerequisites must become blocked, never passed or silently skipped.

## Onboarding and drift

New repositories start with explicit unknown fields. Existing repository discovery MAY read bounded, known manifests and configuration; no broad semantic source scan by default. It MUST be read-only, mark guesses inferred, show sources, and ask for confirmation when needed. Once a valid manifest exists, normal workflows MUST consume it, not re-discover. Drift detection is a separate diagnostic; never silently update a confirmed declaration. A project with no services declares confirmed [] and does not provision containers solely because the toolkit is installed.

## README

The generated section has fixed domain order, alphabetically sorted fields, a one-line JSON record for each field (including explicit null/status/source/reason), and planning blocker summaries. JSON is escaped for Markdown safety. Rendering must be deterministic from an identical valid bundle; no timestamps or local absolute paths. The generated section is machine-readable but not canonical configuration. Synchronization replaces only the single valid marked region, preserves prefix/suffix exactly, appends when absent, rejects malformed/duplicate markers. Actual file write and atomic replacement are 1B; the reference returns text only. Agents should read relevant domain files for structured consumption, not parse user prose.

## Migration/versioning

Unknown schema versions fail closed; no best-effort coercion. A new incompatible schema requires a new version, explicit forward migration, fixture pairs, validation of output and maintainer review. The reference legacy prototype engineering.json migration produces an inferred, non-executable proposal; preserves the entire parsed original, records a hash of original bytes, and reports unmapped hints. The original file must be retained unchanged; no installation or execution is authorized. No general v2 migration exists before a v2 schema exists. Migration must preserve input or reject unsupported representations rather than silently discard information.

## Scope

Phase 1A supplies reference validation, rendering/merge and legacy proposal only. No project execution, sandbox, signer, service lifecycle, reviewer invocation, branch protection, or enforceable architecture imports are implemented here. These are explicit later phase acceptance contracts, not current product capabilities.

## Approval modes (normative for future controller)

The review.approval_mode record requests one of supervised, selective, autonomous. New projects start unknown until an authorized maintainer chooses a mode; selective is the recommended onboarding default. Unknown, inferred or stale mode blocks release planning. A manifest cannot authorize its own mode: the trusted controller resolves it against externally approved project/task policy and uses the stricter requirements. A task may restrict, never expand, externally granted authority. 

- supervised: human approval of plan and merge/release.
- selective: routine operations within a preauthorized scope proceed after required verification and independent review; elevated-risk operations require explicit approval.
- autonomous: no per-task human approval for operations already authorized by external policy. Out-of-scope operations block rather than self-escalate; a separate approval may expand scope in a future run.

All modes retain sandbox enforcement, bounded revisions, protected tests, independent reviewer, trusted signed evidence, exact snapshot binding, cleanup and auditable controller decision. A fresh review cannot be disabled by the implementation agent. Elevated-risk classification and allowable merge/release destinations are externally controlled; changes to trust roots, protected gates or effective permissions require separate authorized policy change, never self-approval. GitHub branch protections still apply; no bypass. Cryptographic evidence signing is automated machine attestation, unrelated to whether a person approves the patch. Phase 1A validates the requested mode only and implements no merge or release authorization.

### Harness profiles (compatible RES v1 extension)

The implementer/reviewer selection record accepts exactly one of `adapter` (legacy identifier) or `profile` (logical operator-owned harness profile), plus `model`. Existing records remain valid but managed harness planning requires an explicit profile; no implicit migration of provider names. Profile registry and versioned contract are described in [harness integration](../architecture/harness-contract.md).

### Optional agent-assisted onboarding

For an existing codebase, a user may explicitly request an exploratory agent to inspect source, configs, tests and docs. Exploration is an additional answer producer, not a replacement for bounded discovery, questionnaire, existing manifests, or ordinary manifest-driven workflows. It must return standard RES records with evidence and leave unestablished fields unknown. Import validates the entire existing RES bundle and uses the existing questionnaire transaction and generated README. Agent proposals remain inferred; existing records and authority declarations are not silently replaced. See [agent-assisted onboarding](agent-assisted-onboarding.md).
