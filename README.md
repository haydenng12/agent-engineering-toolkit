# agent-engineering-toolkit
AET gives agents and harnesses a controlled way to propose, verify and review software changes. A separate agent can review a candidate for a solo maintainer. The owner sets the policy and the controller enforces it. See [agent review and release authority](docs/specifications/agent-review.md) for role boundaries and the distinction between current verification and planned orchestration.

## ICM-first engineering context (Phase 1D+)

ICM is the primary project knowledge layout for new CLI onboarding. Typed execution declarations retain the existing validators; existing RES projects may migrate explicitly. See [ICM integration](docs/specifications/icm.md). Read the [specification and reference implementation guide](docs/specifications/README.md), [threat model](docs/security/threat-model.md), and [release gates](docs/specifications/release-gates.md). Phase 1A defines and validates contracts; it is not an agent sandbox or execution system.

## Phase 1B CLI

See [onboarding and portable execution planning](docs/specifications/phase-1b.md) for installation, commands, compatibility and limitations.

### Locked development install

From the repository checkout, run `python -m pip install --require-hashes --only-binary=:all: -r requirements-runtime.lock -r requirements-build.lock`, then `python -m pip install --no-deps --no-build-isolation .`. See the Phase 1B specification for platforms and provenance limitations. Do not regenerate locks silently.

## Protected verification

See [Trusted verification and evidence](docs/specifications/phase-1e.md) for protected checks, operator approval and independent verification of signed results.
