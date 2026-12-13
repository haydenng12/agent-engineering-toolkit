# Trusted verification and evidence

The Phase 1E controller verifies a bounded black-box contract. Each required check specifies a command in an operator-approved image and the SHA-256 digest of the complete expected stdout byte stream. The controller compares its own observation after the workload exits and cleanup finishes. A candidate can print a test report, change its test configuration or exit zero. Only the behavior measured by the approved contract can earn acceptance. The policy author must choose checks that discriminate correct from incorrect behavior.

## Trust and deployment

Use a separately installed, reviewed AET wheel, a trusted Python environment, system OpenSSH and an operator-owned Linux Docker host with qualified runsc. Start the controller from a trusted working directory with isolated Python imports. Keep the private state directory, signing key, allowed signers, policy and grant outside the candidate. Place candidate source in an operator-created Git checkout. Git metadata and the checkout must be protected from concurrent hostile host writers. The candidate may run only inside the sandbox. A local agent with the operator's OS privileges is outside this model.

A release authority independently selects the policy and signer principal, reviews the plan, and issues an approval and challenge scoped to the actual decision. Candidate RES declarations can restrict execution or block readiness. They cannot select the authoritative policy, grant, controller or signer. Git author identity and the GitHub user who pushed a commit are independent of this trust configuration.

## Technical review and release

The reviewer role used for sandbox probes limits workload access. Running those probes does not create an independent review session. The [review procedure](agent-review.md) allows an external harness to perform the separate technical review in Phase 1E. The decision ledger records evidence acceptance only. A separate release authority must also check reviewer isolation, review outcome, applicable owner approvals, current head and base, and effective branch protection. See [E1 through E6](release-gates.md#phase-1e-verification).

## Policy and source

The [policy schema](../../schemas/verification-policy-v1.schema.json) defines the interchange structure. Unknown keys, duplicate JSON keys and duplicate check IDs are errors. All checks are required, ordered and scoped to one profile per policy. Separate quick and full policies can select different suites. Revision and criteria fields are human identifiers. The suite digest covers every command, argument and expected output. The policy digest covers the complete parsed policy using AET's canonical JSON representation, including a final newline. Whitespace and JSON member order have no effect.

The external sandbox grant uses the [Phase 1C format](phase-1c.md). Approve roles implementer for provisioning and reviewer for the protected probes. Only regular explicitly approved files reach the workload. The controller records the baseline commit, relative path, byte length, content digest, normalized read/execute mode and working-input status. Selected untracked and generated files participate like other source inputs. Directory discovery does not add files to a grant. The approved image and the protected definitions supply the remaining execution inputs. Review the file list for completeness.

Each real sandbox invocation re-stages the inputs and compares the staged manifest with the approved digest before starting the workload. Changes to selected bytes or executable bits require a fresh plan. AET rejects symlinks, hardlinked source files, nested repositories, submodule paths, non-ASCII source paths and unresolved Git LFS pointers. A materialized ordinary file is evaluated by its actual bytes. AET does not certify a whole Git working tree from an allowlisted subset.

Before signing, the controller recomputes the plan to detect changes to HEAD, selected inputs, installed code or context during execution. A changed plan leaves the challenge reserved without evidence. This final comparison cannot detect transient changes that were reverted. Keep the checkout protected throughout execution.

The offline checker validates the policy and cross-checks the source list, snapshot, environment lock, workload image, provisioning grant, suite and context against the approved plan. It cannot independently reconstruct the source bytes or decide which commit should merge. The relying party must bind approval to the current merge candidate. Challenges encode 16 to 32 whole bytes in lowercase hexadecimal. Keep state, handoff and redemption directories under trusted ancestry to prevent replacement of replay records.

### Runtime and time budgets

The authority pins `runtime_sha256` to the SHA-256 of the reviewed **runsc executable**. The workflow also verifies the download archive separately. Before creating each protected workload the controller hashes the regular file identified by the local Docker daemon's absolute runsc path. The receipt includes that observed digest. A missing or different build cannot yield a bound pass. This depends on a trusted daemon, stable host files and qualified runtime configuration. The digest alone cannot attest runtime arguments or kernel enforcement.

The approved plan carries the confirmed RES `run_seconds` limit. A single monotonic deadline covers provisioning and all probes, including setup and time spent between workloads. Each sandbox enforces the earlier of that deadline and its own command cap. Cancellation and incomplete cleanup stop further probes. Cleanup retains its separate safety allowance even after expiry. Reaching the overall cap, including time spent cleaning up, blocks acceptance. Signing and offline inspection remain subject to the separate freshness rule.

The signed `run_elapsed_ms` covers the entire execution interval. The checker permits up to one second of difference from the integer wall-clock interval and up to one millisecond of rounding per sequential workload when summing receipt durations. It rejects inconsistent observations and checks the approved overall budget independently of freshness.

**Pre-release migration.** Earlier draft v1 policies, plans and statements without these fields cannot qualify. Obtain the approved runtime digest from the authority, regenerate the plan, renew its approval and issue a new challenge. Never edit previously signed evidence.

## Example

For a program that must print the bytes 42 followed by LF, create this file in the protected authority directory. Calculate the expected digest from the independently specified response. Set APPROVED_RUNSC_BINARY_SHA256 to the 64 lowercase hexadecimal digits from the trusted build record.

~~~sh
expected=$(printf '42\n' | sha256sum | cut -d' ' -f1)
cat > policy.json <<EOF
{"version":1,"project":"answer","revision":"v1","criteria":"answer-v1","signer":"release",
 "runtime_sha256":"sha256:$APPROVED_RUNSC_BINARY_SHA256",
 "max_age":300,"mode":"quick","context":null,"stage":null,
 "checks":[{"id":"answer","argv":["/usr/local/bin/python","-I","/workspace/app/answer.py"],
 "stdout_sha256":"sha256:$expected"}]}
EOF
~~~

Use a reviewed public fixture image or independently verified application image referenced by exact local image ID in the grant. Prefixing a command with an absolute path selects the approved executable. Approve its flags, import behavior and data sources as part of the policy. Never put an authentication secret or confidential expected answer in argv. Checks may consume public inputs. Keep confidential oracle values on the controller. Digests of predictable answers permit offline guessing if disclosed.

The [real qualification fixture](../../tests/sandbox_qualification/test_verification_run.py) constructs a complete example repository, declarations, external grant, policy, disposable Ed25519 key and allowed-signers file. It also demonstrates the ICM handoff.

In a trusted directory, use the installed package to validate and plan. The legacy `aet verify --plan` continues to provide onboarding guidance.

~~~sh
aetctl() { python -I -m aet.cli --project "$CANDIDATE" verification "$@"; }
aetctl policy --policy "$AUTH/policy.json"
aetctl plan --policy "$AUTH/policy.json" --grant "$AUTH/grant.json"
~~~

Review the plan independently, including source, image, controller, effective grants, commands and suite digest. Record its approved digest outside candidate storage. The policy contains exact protected argv. The Phase 1D environment plan provides the repository-specified provisioning commands for review. The controller requires explicit execution authorization.

~~~sh
aetctl run --policy "$AUTH/policy.json" --grant "$AUTH/grant.json" \
  --approved-plan "$APPROVED_PLAN" --challenge "$CHALLENGE" \
  --signing-key "$AUTH/key" --allowed-signers "$AUTH/allowed_signers" \
  --state "$STATE" --apply
aetctl check --evidence "$STATE/verification-$CHALLENGE/evidence.json" \
  --policy "$AUTH/policy.json" --allowed-signers "$AUTH/allowed_signers" \
  --approved-plan "$APPROVED_PLAN" --challenge "$CHALLENGE" \
  --export-dir "$EXPORT" --consume-in "$GATE_LEDGER"
~~~

Generate challenges with at least 128 bits of randomness, for example `python -c 'import secrets; print(secrets.token_hex(16))'`. Issue a fresh expected challenge for each decision. The verifier takes its expected digest and challenge from the relying party. Copying them from an untrusted envelope defeats applicability checking. A previously approved plan describes that snapshot indefinitely. Recompute the plan when deciding whether evidence applies to a current checkout. Read-only inspection permits repeated inspection until expiry. The optional persistent gate ledger admits one successful redemption per challenge across concurrent verifiers on that filesystem. Separate ledgers and restoration of old ledger backups do not provide global replay protection.

### Publication and retries

`check` verifies the envelope and validates the requested destinations before publishing. Directory initialization may leave empty private directories. Export, stage and optional consumption are separate filesystem operations in that order. A later storage failure can leave an export or a complete stage without a redemption. Retry with the original expectations while fresh. An existing export must have the same canonical digest. An existing stage must contain exactly the original summary and envelope bytes. A changed pair blocks. No export, stage, summary or successful inspection is a release authorization.

A successful `check --consume-in` writes a one-use receipt for a passing challenge. It does not establish who issued the challenge. If the operation is interrupted after installation but before acknowledgment, reconcile the private ledger and fail closed. Never delete a receipt to permit a retry.

### Independent decision ledger

Run these operations under the relying party's OS identity on a durable Linux host. Pre-provision a private 0700 directory per project and authority, separate from the controller, legacy receipts and candidate. Use a local filesystem with atomic hard links and file and directory fsync. Keep the same volume across invocations. Protect the clock, storage, backups and trust configuration against rollback. Loss or rollback of any of these inputs requires suspending decisions and reconciling outstanding challenges. The library's integer `now` argument is for trusted tests only. No CLI command accepts a clock override.

The authority resolves the intended full candidate commit from the hosting service and reviews the matching plan from a clean checkout. Supply both expectations independently. The example assumes the trusted `aetctl` function above. The relying party can use a neutral project directory and never needs to execute the candidate.

~~~sh
scope=(--policy "$AUTH/policy.json" --ledger "$DECISIONS" --candidate "$CANDIDATE_SHA" --approved-plan "$APPROVED_PLAN")
aetctl issue "${scope[@]}"
# Supply the returned challenge to the protected controller for one run.
# Collect the complete signed package over the authority's approved transport.
aetctl decide "${scope[@]}" --challenge "$CHALLENGE" --allowed-signers "$AUTH/allowed_signers" --evidence "$PACKAGE"
~~~

`issue` stores a versioned ticket in `issued-<challenge>.json` with a random 256-bit challenge, project, policy digest, approved plan digest, commit and issuance time. It grants no permission to merge. `decide` requires a matching ticket, authentic envelope, identical baseline and unchanged selected Git inputs. The interval from issuance through decision must fit within policy `max_age`. General verification can still inspect modified or untracked inputs. This stricter decision covers only the approved selection. Review that selection and separately bind the hosting service's actual merge candidate and base.

A single exclusive publication stores the signed package and its decision together in `<challenge>.json`. The decision records the ticket, verdict, acceptance, signer principal, snapshot, package digest and decision time. The combined record must fit the 2 MiB publication limit. A verified failure or blocked verdict also consumes the ticket. Invalid evidence produces no decision. Duplicate submissions fail, including after a lost acknowledgment. Treat storage errors as indeterminate and reconcile before reissuing. Only a successful `decide` with both `accepted` and `consumed` true qualifies as a positive verification result. Independent review and merge enforcement are still required.

## Observations and attestation

Phase 1D provisions and executes its approved plan in a fresh environment. The controller verifies its lock and runtime observation before attempting protected checks. The plan records declared toolchain versions, lockfiles and the image. Environment worker probes and candidate check results have limited provenance. Each protected check runs in a separate fresh gVisor workload with a read-only source mount, the same pinned image, and its own observed receipt. Dependencies needed by the protected command must already be in that image. Mutable setup state, dynamically installed packages and live database services from the provisioning workload do not carry into the probe. Cross-container confidential service sessions and trusted counts from arbitrary in-process test runners are unsupported.

The [statement schema](../../schemas/verification-statement-v1.schema.json) and semantic validation apply to a canonical JSON statement. It binds the plan digest, challenge, wall-clock interval, distinct workload receipt IDs, observed snapshot, grant, runtime, image, environment lock, elapsed time, exit status, cleanup and ordered output digests. The enclosing package contains the complete plan. Its integrity is checked against both the signature-covered digest and the independent expectation. Raw output is discarded. Only stdout determines response identity. Both streams count towards the sandbox limit. Detection of the reserved synthetic credential marker blocks acceptance. Transformed and arbitrarily encoded secrets can evade marker detection. Provision trusted images and sanitized candidate inputs, and avoid secrets in filenames and metadata.

An authentic failing statement exits 1. Blocked, invalid, expired, inconsistent or unauthenticated evidence exits 2. A verified pass exits 0. A plan also exits 0 on success and explicitly reports that execution is unauthorized. Use check for independent evidence inspection and decide for a durable verification decision. Verify responses use fixed fields suitable for programmatic consumption.

## Signing authority

The authority provisions a dedicated Ed25519 key outside the candidate on a protected controller OS identity. Use mode 0600 for the noninteractive private key. Place the corresponding line in a separately managed allowed-signers file, for example `release namespaces="aet.verification.v1" ssh-ed25519 AAAA...`. Limit the file to exact principals and approved public keys. Keep write access to the trust store, workflow and policy separate from implementers. OpenSSH enforces the SSHSIG algorithm encoded by the signature and authorized public key. The application supplies a fixed signature namespace. The signing subprocess receives canonical finalized evidence through stdin. No candidate process receives the key, signing socket, or controller credentials.

To rotate, add the replacement public key for the principal, distribute the trust update to relying parties, switch the controller, and remove the retired key. Removing a compromised key rejects old signatures from that key under the current trust file. Previously consumed decisions, offline copies of old trust files, a compromised signer and clock rollback require separate operational handling. See the [attestation decision](../decisions/0002-verification-attestation.md).

## Context, storage and recovery

For an ICM run, first compute the snapshot and policy digest with both context and stage null. Bind the precursor task's snapshot and policy fields to those identities. Prepare its ICM workspace using the normal context planning and digest approval flow. Set context to the resulting context_sha256 and stage to its single-dependent verifier stage. Supply the same external workspace via `--context` to verification plan and run. Approve the resulting final plan. Package integrity, source snapshot, manifest, workflow relation, reference files, compiler, upstream assets and working artifacts participate in binding. The controller renders a verified summary and evidence under `--stage-dir` on check. Treat a copied check.md as presentation. Future reviewers must independently check the envelope.

State is private to the controller. An exclusive challenge directory reserves a run before workload startup. Its absence of evidence means incomplete. Sandbox journals describe recovery of actual workloads. After interruption, inspect `aet --project "$CANDIDATE" sandbox recover --state "$STATE"`, then use its `--apply` operation to clean resources. Reconcile any incomplete run with the operator and start a new challenge. Recovery never signs a historical pass. Successful publication flushes the data and installs a complete envelope atomically. The verified export is a bounded, content-addressed standalone JSON file. Make an authenticated transfer of external expectations separately. Administrators control retention and quota for journals, exports and consumed challenges. Retain replay records through the decision lifetime. Full disks or failed publication block the operation.

## Protected GitHub Actions

Candidate-branch CI exercises the installed package, real signing, sandbox and known candidates with disposable keys. It has no release authority. The [protected workflow template](../examples/verification/protected-workflow.yml) belongs in a separately administered authority repository. It requires a protected default branch and a protected environment named protected-verification. Install policy.json, grant.json and allowed_signers under verification/ in that repository. For confidential policies use an appropriately protected private authority and separately approved runner budget. The supplied public-repository-only example is intended for nonconfidential inputs.

Configure environment variables AET_CONTROLLER_COMMIT, AET_CANDIDATE_REPOSITORY, AET_IMAGE_BY_DIGEST and AET_RUNSC_SHA256, plus the protected environment secret AET_TESTED_CONTROLLER_KEY. Independently verify the controller revision, OCI digest, local image ID in the grant and gVisor archive checksum. Restrict environment deployments to the trusted branch. Enforce independent review through the authority and prevent self-review. Preserve any required GitHub environment reviewers. Dispatch with an exact candidate commit, independently approved plan and externally issued challenge. The template checks the published result before collecting it.

Install an authority-owned executable at `verification/collect`. It receives candidate commit, approved plan digest and challenge as three arguments, and the full signed package on stdin. It must authenticate its transport to the separate relying party and exit zero only after durable acknowledgment. The key file is removed before collection. The workflow collects authentic passed, failed and blocked packages and preserves their exit codes. A missing collector, invalid package, inconsistent status or failed delivery fails the job. The supplied fixture collector writes to a temporary directory only. No production destination or credentials ship with AET.

Only the independent publisher can issue a required merge status. Use the [target protection example](../examples/verification/target-protection.md) for the toolkit's Phase 1E PR. Enforce the [review procedure](agent-review.md) separately from candidate jobs. Re-resolve the PR head and base before publishing. Invalidate the result on either change or expiration. Require fresh authorization at merge time because an old GitHub success does not expire with an AET ticket. Preserve stricter human review rules wherever policy requires them.

## Qualification and scope

- Policy, freshness, signatures, key rotation, signed inconsistent observations, cleanup, canary handling and concurrent publication are exercised in [control-plane tests](../../tests/onboarding/test_verification.py).
- Source staging, provisioning, ICM, protected checks, invalid output, unavailable image, exported evidence and single-use consumption are exercised through the installed CLI in the real gVisor fixture.
- Earlier release gates remain in force. Approval of a production signer and CI authority, protection of the merge decision, release matrix results and independent system review are external release evidence.
