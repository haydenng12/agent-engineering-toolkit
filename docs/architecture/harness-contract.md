# Harness integration contract — AET v2 (Phase 1B+)

Status: implementation candidate; no live provider execution. The prior `aet/harness.py` v1 types remain for prototype compatibility; new integrations use `aet/harness_contract.py`. No silent protocol downgrade.

## Responsibilities and interoperability

AET owns task acceptance criteria, trusted policy resolution, workspace provisioning, bounded engineering workflows, independent verification/review and evidence. Harnesses own conversation context, model calls, internal tool selection, editing and internal subagents. The adapter translates between them. ACP (Agent Client Protocol) communicates with agent harnesses; MCP (Model Context Protocol) exposes tools/resources to models and agents; RES describes a project's engineering contract. They are complementary. Use the official ACP Python SDK for transport/schema plumbing when enabling live execution. Do not implement custom JSON-RPC framing.

AET's generic ACP v1 mapping accepts an injected asynchronous connection (`request`, `notify`, `close`); the future SDK bridge/supervisor owns process launch, authentication and callback registration. Initialization negotiates ACP version 1; session/new requests a fresh session with no MCP servers; explicit model configuration must be observed before prompt. The first implementation accepts textual prompt chunks and validates a strict role result. It rejects missing/ambiguous model selectors and unsupported stop reasons. Agent updates, model settings and reported usage are untrusted. ACP permission requests default to cancelled; filesystem/terminal client capabilities are not advertised. The live bridge must reject unsolicited client tool methods and route approved operations through the supervisor. ACP is not a sandbox. No direct CLI/SDK provider integration is registered yet.

## User-level profiles and project roles

Profiles live in an explicit operator-owned configuration file outside the repository, with logical names, trusted adapter identifiers, allowed models, supported roles, execution mode and authentication method. Broker credential references are names only; no API keys, executable paths, environment values, import paths or commands are accepted. Registry uses explicitly supplied trusted factories from the composition root; never imports code from a manifest. Operator is responsible for trust in the profile file; a path outside the repository alone is not authentication. No automatically installed adapters in this phase. An example lives in fixtures/harness/profiles.example.yaml; copy it outside the checkout.

The existing RES review.implementer/reviewer record now allows either legacy adapter/model or profile/model (mutually exclusive). Existing manifests remain valid; plan requires explicitly replacing the legacy adapter selector with a logical profile rather than silently interpreting it. A project may request a model but cannot expand the external profile's allowlist. Different roles may select different profiles even when both use the same adapter. The operator may use a provider login or a broker; actual credential acquisition is not implemented. No credentials in events or request data.

Example (from an installed toolkit):
    aet --project PATH harness list --profiles /operator/profiles.yaml
    aet --project PATH harness plan --profiles /operator/profiles.yaml --role reviewer

These are inspection-only. The plan explicitly blocks managed execution. The CLI does not accept provider secrets or launch an executable. Later commands will add installed-adapter discovery and health checks, not automatic package installation from untrusted project data.

## Contract and negotiation

Version 2 of the AET contract is separate from ACP's version 1. An adapter declares supported AET versions and capabilities: fresh sessions, cancellation, validated structured results, selectable model, optional resume, usage quality, auth methods. Claims do not prove enforcement. The controller supplies separately established isolation, read-only workspace, deadline, hard token/cost cap capabilities. Hard limits require enforceable mechanisms; soft limits explicitly warn of overshoot and require usage telemetry. Cost uses integer micro-USD (one USD = 1,000,000 units), never floating-point money. A zero cost limit is legitimate; it requires an external mechanism that prevents charges, not merely reported zero. Missing budgets block. ACP usage_update.used describes context occupancy, not total billed tokens; generic ACP mapping reports cumulative usage unavailable. Model selection or prompt schema is checked, not proof of provider honesty. Negotiation always returns authorized=false; compatibility is not authorization.

Managed mode requires external controls. External mode is useful for importing patches and verification but must not certify the original session as managed or sandboxed. The current API blocks launching external sessions; an external-patch intake path is future work.

## Context and structured outcomes

Apply [agent review and release authority](../specifications/agent-review.md) when qualifying reviewer independence. The controller must establish distinct execution identities, read-only access and evidence provenance separately from the harness response. A new conversation ID proves none of these controls by itself.

Request carries role, run/request IDs, exact input snapshot and policy digests, logical profile, model, opaque workspace handle, task, acceptance criteria, document/evidence/prior-finding references by digest and explicit budgets. Reviewer receives original requirements, relevant diff and trusted verification evidence, never implementation chat history. The future trusted context builder resolves and mounts only authorized content, verifies hashes, and separates instructions from untrusted document data. A reference alone does not load content. No provider key or host path in request.

Versioned JSON Schema defines separate implementation and review payloads. Review must cover each requested criterion exactly once; evidence digests must belong to the provided set. Pass requires every criterion passed with evidence and no blocking findings. Claims are advisory; independent tests and evidence checks remain authoritative. An implementation payload lists claimed changed paths, which the controller must independently diff and validate. Reject malformed JSON, duplicate keys, extra fields, wrong roles and inconsistent review verdicts. Never interpret a completed turn as approval.

## Lifecycle and recovery

Adapter interface: capabilities, start, prompt, events(cursor,limit), cancel, close. Fresh connection/session per role; never resume implementer history for review. Persistent SQLite ledger stores run/request identity, role/profile, snapshot/policy digest, provider session ID, lifecycle state and terminal outcome. Unique request and session IDs, transactional compare-and-set transitions, and recovery interruption prevent reuse and stale transitions. Controller must own DB outside candidate workspace. Global provider IDs are conservatively unique across profiles. Closing connection or marking interrupted is not proof that descendants stopped. On recovery, supervisor first establishes exclusive run ownership, marks uncertain active records interrupted, cleans workloads, and starts new sessions under a new request ID. No automatic resumption, cross-process scheduler, provider reattachment or resource reclamation implemented here.

## Conformance and future gates

Tests run with a scripted in-memory ACP connection and deterministic schema/registry/ledger fixtures, no model API calls. They cover version negotiation, external profile boundaries, hard vs soft budgets, strict payloads, model selection, event ordering and bounds, cancellation, session identity and persistence. Phase 1C supplies real isolation/deadlines; 1E supplies trusted evidence; 1F binds the official SDK to supervisor-provisioned transports and implements actual harness orchestration, credential flows, independent review and adapter certification. No live provider claims until real conformance tests pass. Never enable paid calls in CI or start a live model session without explicit authorization.

References: https://agentclientprotocol.com/protocol/v1/initialization ; https://agentclientprotocol.com/protocol/v1/session-setup ; https://agentclientprotocol.com/protocol/v1/prompt-turn ; https://agentclientprotocol.com/protocol/v1/session-config-options ; https://agentclientprotocol.com/protocol/v1/security ; https://agentclientprotocol.com/libraries/python .

Reusable conformance: `aet.harness_conformance.exercise_completed` and `exercise_independence` accept explicitly injected disposable adapter factories and typed task fixtures; they test lifecycle, structured payload and fresh identities, and always report no certification. The complete suite adds ACP-specific negative protocol cases. Invalid incoming callback updates poison the session even if a transport swallows the callback exception. Retryable transport-close failures and timed-out ledger outcomes remain distinguishable from successful completion. No process termination is inferred from transport close.

## Optional existing-repository explorer

A third read-only harness role, explorer, is an optional producer of existing RES questionnaire answers, not a new manifest or mandatory workflow. Its result includes ordinary {domain, field, record} answers plus field-linked source citations and the input manifest digest. It cannot grant permissions or confirm its own claims. The same validator, transaction and README synchronization are used for human and agent answers. See [agent-assisted onboarding](../specifications/agent-assisted-onboarding.md). A managed explorer must have read-only isolation, external policy and budgets before any live invocation; its profile is operator-owned, not a required project manifest field. Existing adapter roles and manifests continue to work.
