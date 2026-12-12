# Agent Engineering Toolkit

Portable, deterministic engineering infrastructure for coding agents and humans.
Python 3.10+; no toolkit dependencies or model credentials.

## Quick start

1. Clone this repository.
2. Run python bootstrap.py --project PATH to preview detected checks.
3. Review commands, package manager, runtime and setup warnings.
4. Run python bootstrap.py --project PATH --apply --ci to install missing files.
5. Review engineering.json and the generated CI workflow; customize as needed.
6. From the target project: python .engineering/verify.py --full

Use --list to inspect the exact planned commands without executing them. Use --quick for fast checks; --setup explicitly runs configured installation
steps. A failing or missing required command returns nonzero. Reports are stored
in .engineering/reports and can be uploaded by CI.

Install skills separately: python bootstrap.py --skills-dir PATH --apply.
Existing files, including AGENTS.md, are never overwritten by bootstrap.

See [usage and limitations](docs/usage.md). Phase 1 does not claim formal
verification, automatic bug reproduction, sandboxing or agent evaluation.
