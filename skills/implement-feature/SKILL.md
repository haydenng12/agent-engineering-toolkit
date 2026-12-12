---
name: implement-feature
description: Use for new behavior or changes to existing functionality with acceptance criteria.
---
# Implement a feature

1. Locate existing instructions, interfaces, relevant tests and architecture decisions.
2. Define observable acceptance criteria, scope and non-goals. Identify data, authorization and compatibility risks. Use the feature template if available.
3. Inspect the verification plan; record baseline failures separately. If a required behavior is ambiguous, state the assumption or request a decision.
4. Implement the smallest coherent change. Add tests at the narrowest useful level, including boundary and failure cases. Do not alter gates to make checks pass.
5. Run quick checks during development and full checks before requesting review. Use isolated test services and no production data.
6. Report changed files, acceptance criteria, actual command results, known gaps and risks. Never claim unexecuted checks passed.

Stop and escalate after two repeated failures with the same cause, or if approval or external access is needed.
