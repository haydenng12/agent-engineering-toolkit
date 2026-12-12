# Free-only CI policy

Owner requirement: no paid GitHub Actions usage. Public repository standard hosted runner compute is free; this is not an account spending cap. Repository jobs check event repository visibility before allocating runners. If private, skip; a skipped job is not certification evidence. Maintainers must configure a hard zero paid Actions budget at account level, keep cache limits at included allowance, and inspect old storage. Never raise spending limits or enable billable services without owner approval.

## Tier selection

- Quick: each push and PR (including stacked PRs) runs Linux Python 3.12 RES and onboarding coverage gates, with no package-manager matrix. PRs verify the prospective merge snapshot; push runs verify the branch. Separate concurrency groups cancel outdated runs of the same event/ref.
- Integration: PRs additionally run one Linux Node 22.14.0 minimum-tier manager fixture job and one Linux Python 3.12 manager fixture job. No full OS matrix on a normal PR.
- Certification: explicit workflow_dispatch of AET onboarding and compatibility, or intentional push to a branch named certify/<release-or-snapshot>. The latter permits pre-merge certification while the workflow does not yet exist on main. Run 12 onboarding, 18 Node and 12 Python-manager jobs (42); RES contracts and coverage also run on the certification onboarding matrix. Preserve all existing assertions and coverage floors. Certification is evidence for the exact tested commit, not an automatic merge. Never create certification branches on routine changes. Standard PR triggers do not select certification.
- Wheel lock collection: explicit workflow_dispatch or intentional push to wheel-lock-review/<name> only. Never re-collect hashes on ordinary pushes.

Use only standard ubuntu-latest, windows-latest, macos-latest runners. Maximum parallel matrix jobs per job family: 3; bounded timeouts, read-only permissions, no persisted checkout credentials, no artifact upload, no dependency caching, no paid APIs or cloud services. Logs and summaries are sufficient for this development phase. A future evidence-store implementation must separately budget and approve retention. Full certification remains mandatory before claiming supported compatibility or release; representative tests are not a substitute. Do not rerun historical expensive workflows without inspecting their exact workflow version.

The public guard is defense in depth based on the event visibility; it is not a substitute for account billing settings, nor a trusted gate against malicious workflow edits. Do not expose secrets to fork PRs or use pull_request_target for candidate execution. No claim of a universal financial guarantee.
