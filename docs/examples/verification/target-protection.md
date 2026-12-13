# Protecting the AET Phase 1E target

The toolkit PR targets `phase-1d-plus-icm`. The six GitHub Actions contexts below supply development evidence. The separate check named `AET independent release` must come from an independently controlled GitHub App. A GitHub Actions job using the same name cannot fulfill that requirement.

## Before installation

The owner must approve the external policy and designate an independent publisher. Keep its installation and signing credentials outside candidate jobs and the implementing agent's account. Give it read access to the candidate and PR metadata and permission to publish checks. It does not need repository administration or permission to merge. The owner retains the merge decision.

The publisher must verify the immutable review record and enforced role separation, the relying party's fresh positive decision, separate approval of any trust changes, required CI, and the exact repository, PR, base and tested revision. Bind the check to the revision GitHub evaluates. Require revalidation when the base or candidate changes and at merge time. If the publisher cannot keep a stale success from authorizing a merge, block release. An App ID restricts the publisher but cannot verify the quality of its decisions.

## Generate the ruleset

On an independently administered machine, review this example against the current target, policies and check names. Set AET_PUBLISHER_APP_ID to the verified numeric **App ID** of the publisher. Confirm that the expected app has actually reported its check on a disposable PR. GitHub Actions uses App ID 15368 on this repository. Recheck that value before use.

~~~sh
jq -en --arg app "$AET_PUBLISHER_APP_ID" '
  (if ($app | test("^[1-9][0-9]{0,14}$")) and $app != "15368"
  then ($app | tonumber) else error("Independent publisher App ID required") end) as $publisher |
  {
    name: "AET Phase 1E target",
    target: "branch", enforcement: "active", bypass_actors: [],
    conditions: {ref_name: {include: ["refs/heads/phase-1d-plus-icm"], exclude: []}},
    rules: [
      {type: "deletion"}, {type: "non_fast_forward"},
      {type: "pull_request", parameters: {
        required_approving_review_count: 0, dismiss_stale_reviews_on_push: false,
        require_code_owner_review: false, require_last_push_approval: false,
        required_review_thread_resolution: true
      }},
      {type: "required_status_checks", parameters: {
        strict_required_status_checks_policy: true,
        do_not_enforce_on_create: false,
        required_status_checks: (([
          "contracts", "docker", "environment", "onboarding (ubuntu-latest, 3.12)",
          "python-managers (ubuntu-latest, 3.12)",
          "node (ubuntu-latest, 22.14.0, minimum, 10.9.2, 9.15.9, 1.22.19, 4.6.0)"
        ] | map({context: ., integration_id: 15368})) +
        [{context: "AET independent release", integration_id: $publisher}])
      }}
    ]
  }' > aet-rules.json
~~~

This additive ruleset delegates technical review to the independently enforced status. Zero additional GitHub review votes applies only to this example for a solo maintainer. Do not relax existing review requirements. The owner or authorized administrator can create the reviewed ruleset with GitHub's repository rulesets API. Keep administration separate from the publisher.

## Acceptance record

Test equivalent rules on a disposable target before enforcing them on the actual branch. Record the active ruleset ID, effective branch rules, app identity, bypass list, current SHAs, independent review, decision digest, timestamps and outcome for every test. Demonstrate that a fresh approved candidate can proceed. Confirm denial with missing review, absent or wrong status source, stale evidence, substituted package, replay, changed head or changed base. Never use the release PR for a test merge.
