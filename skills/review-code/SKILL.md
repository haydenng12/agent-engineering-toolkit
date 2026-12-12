---
name: review-code
description: Use to independently review a diff, PR or completed implementation against its requirements.
---
# Review code independently

Start in fresh context when possible. Read the original task, acceptance criteria, relevant architecture, diff and raw evidence. Do not rely solely on the implementer's summary.

Check correctness, security, error paths, concurrency, compatibility, test quality, and whether the scope is justified. Inspect changes that disable checks, alter test assertions or increase permissions. Re-run relevant checks if evidence is missing or suspect and the environment is safe.

Return blocking defects first with file and line references, observed consequences and suggested direction; then non-blocking suggestions. State pass, fail or uncertain, the evidence examined, and remaining gaps. Do not edit the patch during review or claim independent review if you were the implementer.
