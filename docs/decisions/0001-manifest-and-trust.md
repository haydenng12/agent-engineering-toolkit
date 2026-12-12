# ADR 0001 — Manifest-driven engineering and external trust

Status: proposed for Phase 1A review.

Context: heuristic discovery and a local verification script cannot establish project intent or trustworthy results. User wants standardized structure, explicit unknowns, reproducible services, sandboxed agents and independent review.

Decisions:
1. Use six versioned YAML domains with JSON Schema Draft 2020-12; use PyYAML safe loading and jsonschema rather than a custom parser/validator. Add bounded parsing and duplicate-key rejection because safe loading alone does not provide those contracts.
2. Generate a fixed README region from the manifest. Preserve existing docs and AGENTS.md. Treat layout as logical component paths, not a universal physical tree.
3. Preserve legacy configuration as a non-executable migration proposal. Discovery is onboarding only; execution uses validated manifest plus external authorization.
4. Keep policy/evidence authority outside candidate workspace. Select mature container/VM, OS supervisor, package managers, and attestation libraries in later phases based on tested capabilities. No bespoke crypto or container runtime.
5. Separate reference contracts from prototype PR #1; branch from main, no dependency on prototype scripts. Later integrate validated functionality after review.
6. Keep validation and planning independent of agent provider. First adapter candidate is Codex, subject to tested permissions and version support.

Alternatives rejected: README-only configuration (fragile parsing); mandatory identical src/ layout (framework incompatibility); flat giant manifest (context/ownership cost); automatic discovery on each run (drift and ambiguity); trusting local JSON reports (tamperable); signature-only trust (does not prove test quality); agent-native isolation as sole guardrail (provider-specific).

Tradeoffs: more manifest files, YAML scalar conventions, explicit confirmation burden, stricter onboarding, need for a trusted policy distribution and adapter version matrix. Reduce friction with profiles and generated proposals rather than weakening requirements.

References: JSON Schema https://json-schema.org/draft/2020-12/schema ; jsonschema https://python-jsonschema.readthedocs.io/en/stable/validate/ ; PyYAML https://pyyaml.org/wiki/PyYAMLDocumentation ; in-toto/SLSA https://slsa.dev/ ; Sigstore https://docs.sigstore.dev/ .

7. Approval mode is configurable; a trusted controller can automatically approve routine operations within externally delegated authority. Evidence signing and independent agent review remain mandatory regardless of human participation. No candidate-controlled mode change grants additional authority.
