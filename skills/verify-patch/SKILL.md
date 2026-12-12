---
name: verify-patch
description: Use after implementation or before review to gather actual evidence that a patch is correct.
---
# Verify a patch

1. Identify baseline and patched commits or dirty state. Inspect requirements, diff and relevant tests.
2. For bug fixes, run the same regression test against both versions in isolated environments where feasible. Verify it fails for the expected reason before and passes after. A skipped test or dependency failure is not reproduction.
3. Inspect the configured plan, then run full verification. Check actual exit codes, test counts and failures.
4. Review changes to tests, CI, lockfiles, authorization and configuration. Do not silently weaken a gate.
5. Report actual commands and results, commit identifiers, report location, and unexecuted checks. Mark evidence as incomplete if a required environment is unavailable.

Do not claim a green report proves the absence of defects. Escalate unresolved failures.
