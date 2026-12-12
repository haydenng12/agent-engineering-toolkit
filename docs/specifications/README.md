# Phase 1A — Repository Engineering Standard (RES)

Status: proposed, version 1. No runtime security guarantee is conferred by this phase.

Normative documents:
- [RES v1](res-v1.md): manifest format, discovery, readiness, docs and migration.
- [Architecture](../architecture/control-planes.md): interfaces and trust boundaries.
- [Threat model](../security/threat-model.md): assets, threats, controls and residual risk.
- [Engineering release gates](release-gates.md): measurable acceptance requirements and later phase gates.
- [ADR 0001](../decisions/0001-manifest-and-trust.md): choices and rejected alternatives.
- [Machine schema](../../schemas/res-v1.schema.json): Draft 2020-12 structural contract.

Reference implementation: contracts/res.py. Fixtures: fixtures/res-v1. Test suite: tests/contracts.

Run from the toolkit repository:
    python -m pip install -r requirements-contracts.txt
    python -m contracts.res validate --project fixtures/res-v1/incomplete
    python -m contracts.res readiness --project fixtures/res-v1/incomplete
    python -m contracts.res readme --project fixtures/res-v1/service-project
    python -m unittest discover -s tests/contracts -v

The incomplete fixture is intentionally structurally valid but not ready to plan verification. The service fixture is illustrative, not a runnable application, and is blocked for review and release until trusted evidence configuration is declared. The commands do not execute project scripts, install into a target, modify a README, or authorize an agent. Reference output is to stdout only.

Exit codes: 0 valid/ready or successful render/proposal; 1 valid but blocked readiness; 2 invalid or inaccessible input. The future installable CLI is Phase 1B.

See the [structured README excerpt](structured-readme-example.md) and [complete generated incomplete-project fixture](../../fixtures/res-v1/incomplete/README.md). Direct reference dependencies are version-pinned; a reviewed transitive/platform lock and distribution provenance remain Phase 1B work.
