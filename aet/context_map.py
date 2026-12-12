"""Advisory ICM system map derived from declared component boundaries.

Allowed dependencies describe permission, not observed imports. Never use this
map to omit mandatory verification or automatically infer policy.
"""
from contracts import res
from . import sandbox_policy as sp
from .context_workspace import digest

def impact(bundle,paths):
    res.validate(bundle)
    if not isinstance(paths,(tuple,list)) or not 1<=len(paths)<=128:
        raise res.ContractError("Specify one to 128 changed paths")
    for path in paths:
        if not isinstance(path,str):raise res.ContractError("Expected changed path string")
        res.portable_path(path)
    paths=sorted(set(paths))
    architecture=bundle["architecture"]
    known=architecture["components"]["status"]
    components=architecture["components"]["value"] or []
    matched={}
    for path in paths:
        matched[path]=sorted(c["id"] for c in components if path=="." or c["path"]=="." or sp.overlap(path,c["path"]))
    direct={c for matches in matched.values() for c in matches}
    dependencies=architecture["allowed_dependencies"]
    affected=set(direct)
    if dependencies["status"]=="confirmed":
        edges=dependencies["value"]
        # Potential reverse impact: consumers allowed to depend on a changed component.
        while True:
            expanded=affected|{edge["from"] for edge in edges if edge["to"] in affected}
            if expanded==affected:break
            affected=expanded
    checks=bundle["verification"]["checks"]
    available=checks["value"] or []
    return {"version":1,"manifest_sha256":digest(bundle),"changed":matched,"unmapped":[p for p in paths if not matched[p]],
            "component_status":known,"dependency_status":dependencies["status"],"check_status":checks["status"],
            "direct":sorted(direct),"potential_dependents":sorted(affected-direct),
            "related_checks":sorted(c["id"] for c in available if c["component"] in affected or c["component"] is None),
            "mandatory_checks":{mode:sorted(c["id"] for c in available if mode in c["profiles"]) for mode in ("quick","full")},
            "authorized":False,"limitations":["Declared boundaries and permitted dependencies, not observed imports.",
            "Related checks are advisory; every mandatory selected check still runs. Unknown or inferred data is not authority."]}
