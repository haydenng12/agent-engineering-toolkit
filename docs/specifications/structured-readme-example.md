# Structured README example (excerpt)

A project's own README can contain its introduction, screenshots, installation instructions and any other human-written content. A generated section is appended or replaced between exactly two markers. Below is an excerpt, not a complete valid generated region.

    <!-- AET:RES:BEGIN -->
    ## Engineering context (RES v1)

    Generated from .engineering/*.yaml. Edit the manifests, not this section.

    ### Project

    - identity: `{"reason": null, "source": "Maintainer declaration", "status": "confirmed", "value": {"description": "Example project", "id": "example", "name": "Example"}}`
    - deployment: `{"reason": "Deployment not established", "source": null, "status": "unknown", "value": null}`

    ### Planning blockers

    - release: project.deployment: unknown; policy.signing_identity: unknown

    <!-- AET:RES:END -->

The actual output contains all declared fields and all planning blockers, generated in fixed order by contracts.res. Agents consume domain YAML directly for reliable parsing; humans can identify missing information by looking for unknown/inferred/stale status. The README is derived, never a second authority. 
