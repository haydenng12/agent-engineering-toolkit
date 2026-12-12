# Phase 1B — onboarding and portable execution planning

Status: implementation candidate, not an execution sandbox. All project commands remain plans until Phase 1C. Running project code on the host would violate the RES trust boundary.

## User workflow

Install from a reviewed checkout with Python 3.10/3.12:
    python -m pip install -r requirements-runtime.txt
    python -m pip install --no-deps .

Use aet --project PATH before the subcommand.
- init (preview) / init --apply: create six unknown-filled domain files and generated README.
- discover --location app: inspect only known configuration files at explicit locations, never recurse.
- onboard --location app --apply: install inferred proposals and source hashes; preserve AGENTS.md and existing README prose. Default location is repository root.
- validate: structural/semantic validation of the six domains.
- doctor --operation verify: planning blockers, never authorizes execution.
- docs sync / docs sync --apply: preview/atomically replace the generated region.
- drift: compare bounded source hashes and generated documentation. drift --acknowledge REASON --apply explicitly accepts a reviewed source baseline without confirming any declarations. Add --location app to explicitly track another directory; no source tree walk.
- set-field DOMAIN FIELD --status confirmed --source SOURCE --value-json JSON --apply: edit one record after validating the entire bundle. Preview by omitting --apply; use docs sync afterward.
- compatibility: exact candidate version matrix.
- verify --plan --quick / verify --plan --full: pure plan and explicit blockers; no project command execution.

For fields not discovered, edit the YAML record with confirmed typed value, provenance and null reason. An inferred value must be reviewed. No confirmation is authenticated by this CLI. Existing .engineering is never overwritten by init/onboard. The legacy engineering.json is retained. On failure during installation, roll back the newly installed domain directory; per-file replacement is atomic. This is cooperative local editing, not a transaction against hostile concurrent processes or crash-proof distributed storage. Review stale lock/partial install manually after a hard interruption.

## Candidate compatibility matrix

Exact pins, not arbitrary version ranges or claims of latest support. The candidate matrix is machine-readable in aet/compatibility.json. Test two versions per Node package-manager family on Windows/macOS/Linux with Node 22.14.0; test Python 3.10/3.12 with pip, uv and Poetry; the exact candidate patch versions reflect observed Phase 1A runner availability (3.10.11/3.10.22 and 3.12.10/3.12.16). CI selects installed minor series, records actual interpreter, and the adapter rejects unlisted exact patches. Unsupported exact versions fail closed. npm/pnpm/Yarn tests provision the real CLI, generate lockfiles in disposable fixtures, reinstall using locked mode, exercise successful and failing scripts, test local dependencies and workspaces, and reject missing dependencies without changing lockfiles. Python fixtures cover pip hash validation, uv and Poetry locked project setup and failure behavior. Check actual CI logs before advertising support. Version resolution is an exact declared pin, not automatic installation of arbitrary versions. Toolchain acquisition and execution inside sandbox will be implemented in 1C. Runtime manifest package_manager name for both Yarn generations is yarn; version selects the generation.

## Dependencies and provenance

Use setuptools, jsonschema, PyYAML and coverage rather than custom packaging/parsing/testing. Runtime dependencies are exact-version pinned in requirements-runtime.txt, including transitive dependencies. Build dependencies are exact pinned in pyproject.toml. CI verifies pip check and installed CLI outside checkout. This is not a hash-locked multi-platform wheel supply chain: registry trust, reviewed distribution hashes, signing and sandboxed provisioning remain outstanding. Never claim candidate CI is independently protected evidence.

## Acceptance and limits

No recursive discovery in normal execution; dry run writes nothing; unknowns stay unknown; explicit source drift cannot silently pass. Existing docs and legacy configs retained. Verify fixture behavior in real CI, not mock manager execution. No external service provisioning, host command execution, permission enforcement or agent orchestration in this phase. Package-manager flags are plans and must be executed under approved policy. 

## Recovery and guided onboarding

`aet configure` presents unknown/inferred/stale fields with schemas and optional values; `--answers PATH` accepts a batch of {domain, field, record} objects. Preview by default, `--apply` to update manifests and generated README in one recoverable transaction. Noninteractive use without answers prints questions. `aet recover` inspects a pending journal; `aet recover --apply` rolls back interrupted edits without overwriting divergent user changes. The OS-backed cooperative file lock is released on process exit; its filename may remain. Journal stores before/after bytes and must not be committed. Durability is per-file atomic rename plus fsync where supported; sudden power loss, remote filesystems and concurrent hostile writers remain outside the guarantee. Python discovery uses explicit .python-version, exact uv required-version / Poetry requires-poetry or [tool.aet] package-manager = "pip@25.1.1" and compatible lockfile. Tool declarations in pyproject.toml are proposals only; absent facts remain unknown.

Harness support: [provider-neutral harness interface](../architecture/harness-contract.md), including typed requests, events, capabilities, session identity, reported budgets and terminal results. Actual provider adapters and review orchestration remain Phase 1F.
