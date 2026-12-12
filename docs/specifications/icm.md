# ICM-first context engineering

Adopt Interpretable Context Methodology as the primary human/agent context organization. Upstream: [RinDig/icm-architect](https://github.com/RinDig/icm-architect), [core conventions](https://github.com/RinDig/icm-architect/blob/main/references/core.md), Van Clief and McDermott, [arXiv:2603.16021](https://arxiv.org/abs/2603.16021). This implementation is an original AET adaptation, not a vendored copy, official ICM schema or automatic execution of the upstream skill.

## Decision

ICM's catalog, shelf, ordered stages and factory/product split replace RES as the user-facing knowledge layout. RES v1's typed records and cross-field validators remain the internal execution declaration model. ICM is a methodology, not a schema for runtime identity, budgets, protected tests or authority. Do not infer executable fields from arbitrary prose. Keep one canonical declaration per fact; no synchronized second YAML manifest.

New CLI init/onboard defaults to ICM; --layout res is explicit backward compatibility. Existing projects use `aet icm migrate` to preview, then `aet icm migrate --approve-digest sha256:... --apply`. Transaction archives exact original YAML bytes as legacy-res-*.yaml (inactive), removes old active names, and creates Markdown references. A partial or mixed layout fails closed. User root AGENTS.md and application files remain untouched. The generated README region becomes routing only. The project shelf is flat inside .engineering for compatibility with recoverable local transactions; per-run workspaces follow numbered ICM stage folders and _shared references. Generated routing files are fixed in v1; custom stages and arbitrary upstream ICM workspace import are future extensions.

Each domain Markdown file has a single fenced typed declaration block with existing status/provenance records. Human prose outside that block survives configure/set-field/explorer imports. Existing validators, sandbox, environment planning, permissions, protected tests, and approvals remain independent. No migration of trust or automatic confirmation. .engineering remains protected by the sandbox. Archive files are historical only.

## Task context

Prepare a scoped view outside the source checkout. An operator task JSON contains task, criteria (ID/description pairs), snapshot and policy SHA-256 identities, evidence and prior_findings digest lists. Example:

```json
{"task":"Fix membership race","criteria":[["AC1","Capacity cannot be exceeded"]],"snapshot":"sha256:...","policy":"sha256:...","evidence":[],"prior_findings":[]}
```

Use `aet context plan --role implementer --task /operator/task.json`; optionally repeat --reference with explicit repository-relative UTF-8 file paths. No recursive scan. `aet context prepare ... --output /operator/new-workspace --approve-digest sha256:...` checks exact plan and creates a new workspace. Role selects reference domains; stage contract includes input paths, process, expected output and controller check. Each package has AGENTS.md, CONTEXT.md, one numbered stage, its task input and output folder, _shared references and a content lock. The context byte budget is not a token cap. Extra references require operator review; a path denylist is not a secret scanner. Evidence digests are identities, not resolved content; missing artifacts must block actual review. The package is a view, not source access isolation. Controller must stage only approved files into an actual sandbox and bind the package to a fresh harness session. Existing ACP adapter still passes document identities only. No live model calls or automated stage progression. No upstream skill installation, no wholesale source restructuring.

Phase 1E should bind exact context lock and environment lock to protected execution evidence; Phase 1F should use verified context references and materialize approved artifacts, enforce role-specific isolation and check results externally. ICM check.md is human-readable status, not proof; generate it only from trusted state. Future context maps, configurable stage contracts, role-specific artifact resolution and actual model walk tests/quality benchmarks are explicit outstanding work. WSL2 and earlier release blockers unchanged.
