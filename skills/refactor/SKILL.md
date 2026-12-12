---
name: refactor
description: Use when changing internal structure while intending to preserve externally observable behavior.
---
# Refactor

Establish the behavior to preserve, public interfaces and baseline checks. Identify consumers, dynamic references and configuration before removing apparently unused code.

Make small cohesive changes, preserving interfaces and error behavior unless an explicit requirement says otherwise. Avoid unrelated features, broad rewrites and unreviewed dependency additions. Use project-supported dead-code tools as leads, not proof of safe deletion.

Run relevant tests after each significant step and full verification at the end. Add characterization tests when baseline behavior is underspecified. Report structural changes, evidence of preserved behavior and any intentional incompatibilities. Stop rather than masking failures.
