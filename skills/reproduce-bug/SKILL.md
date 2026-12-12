---
name: reproduce-bug
description: Use when a bug, regression, intermittent failure or unexpected behavior needs reproduction.
---
# Reproduce a bug

Record baseline commit, dirty status, relevant environment, prerequisites, inputs, expected and actual behavior. Avoid destructive operations or production services.

1. Establish a minimal reproducible sequence and observe the failure.
2. Translate the expected behavior into an assertion or invariant. Prefer a deterministic fixture; for races, use controlled coordination rather than arbitrary sleeps.
3. Write a regression test or replay that fails against the original implementation for the intended reason. Distinguish assertion failures from setup failures.
4. Record commands, exit status and sanitized output. If reproduction is intermittent, record attempts and uncertainty instead of claiming certainty.
5. Hand off the baseline evidence and test to implementation. Do not remove the test once the patch works.

If reproduction is impossible within the available environment, state the blocker and what evidence is missing.
