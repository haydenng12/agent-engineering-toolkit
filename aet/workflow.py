"""Data-only ICM workflow templates. No workflow execution authority."""
from importlib.resources import files
import re
from contracts import res
from . import project,sandbox_policy as sp
from .harness_contract import require_text

NAMES=("bugfix","feature","audit","exploration")
ROLES={"explorer","implementer","reviewer","verifier"}
OUTPUTS={"explorer":"findings.json","implementer":"proposal.json","reviewer":"review.json","verifier":"evidence.json"}

def validate(value):
    if not isinstance(value,dict) or set(value)!={"version","name","stages","references"} or type(value["version"]) is not int or value["version"]!=1:
        raise res.ContractError("Invalid workflow template")
    require_text(value["name"],"workflow name",80)
    if not isinstance(value["stages"],list) or not 1<=len(value["stages"])<=16:
        raise res.ContractError("Invalid workflow stages")
    seen={}
    for i,stage in enumerate(value["stages"],1):
        if not isinstance(stage,dict) or set(stage)!={"id","role","guidance","requires"}:
            raise res.ContractError("Invalid stage contract")
        ident=stage["id"]
        if not isinstance(ident,str) or not re.fullmatch(f"{i:02}_[a-z][a-z0-9-]{{0,40}}",ident) or not isinstance(stage["role"],str) or stage["role"] not in ROLES:
            raise res.ContractError("Invalid stage identity or role")
        require_text(stage["guidance"],"stage guidance",4096)
        if not isinstance(stage["requires"],list) or any(not isinstance(x,str) or x not in seen for x in stage["requires"]) or len(set(stage["requires"]))!=len(stage["requires"]):
            raise res.ContractError("Stage inputs must refer to distinct earlier stages")
        seen[ident]=stage
    # Each implementation must be independently verified then reviewed.
    for stage in seen.values():
        if stage["role"]=="implementer":
            verifiers={s["id"] for s in seen.values() if s["role"]=="verifier" and stage["id"] in s["requires"]}
            if not any(s["role"]=="reviewer" and stage["id"] in s["requires"] and verifiers.intersection(s["requires"]) for s in seen.values()):
                raise res.ContractError("Implementation workflow requires independent verification and review")
    refs=value["references"]
    if not isinstance(refs,list) or len(refs)>16:raise res.ContractError("Invalid reference selection rules")
    paths=set()
    for rule in refs:
        if not isinstance(rule,dict) or not {"path","roles","components"}<=set(rule) or set(rule)-{"path","roles","components","required"}:
            raise res.ContractError("Invalid reference rule")
        if type(rule.get("required",True)) is not bool:raise res.ContractError("Invalid reference requirement")
        sp.safe_path(rule["path"])
        if rule["path"].casefold() in paths:raise res.ContractError("Duplicate reference rule")
        paths.add(rule["path"].casefold())
        if not isinstance(rule["roles"],list) or not rule["roles"] or any(not isinstance(r,str) or r not in ROLES-{"verifier"} for r in rule["roles"]) or len(set(rule["roles"]))!=len(rule["roles"]):
            raise res.ContractError("Invalid reference roles")
        if not isinstance(rule["components"],list) or len(rule["components"])>64:
            raise res.ContractError("Invalid reference components")
        for c in rule["components"]:require_text(c,"component ID",80)
    return value

def load(root,template=None,path=None):
    if template is not None and path is not None:raise res.ContractError("Select a built-in template or external workflow, not both")
    if path is not None:
        with sp.external_path(path,root).open("rb") as stream:raw=stream.read(res.MAX_BYTES+1)
    elif template in NAMES:raw=files("aet").joinpath("workflow_templates",template+".json").read_bytes()
    else:raise res.ContractError("Unknown workflow template")
    return validate(res.parse_yaml(raw))

def select(bundle,workflow,stage_id,role,changed,analysis=None):
    from .context_map import impact
    stages={s["id"]:s for s in workflow["stages"]}
    stage=stages.get(stage_id)
    if stage is None or stage["role"]!=role or role=="verifier":
        raise res.ContractError("Stage does not match agent role")
    report=impact(bundle,changed,analysis=analysis) if changed else None
    components=set(report["direct"]+report["potential_dependents"]) if report else set()
    known={c["id"] for c in bundle["architecture"]["components"]["value"] or []}
    result=[]
    for rule in workflow["references"]:
        if not set(rule["components"])<=known:raise res.ContractError("Reference rule names unknown component")
        if role in rule["roles"] and (not rule["components"] or report is None or report["unmapped"] or report["component_status"]!="confirmed" or report["dependency_status"]!="confirmed" or (analysis is not None and (analysis["incomplete"] or analysis["unresolved"])) or components.intersection(rule["components"])):
            result.append(rule["path"])
    return stage,result,report


def describe(definition):
    validate(definition)
    return {"definition":definition,"stages":[{"id":s["id"],"role":s["role"],"inputs":s["requires"],
             "output":OUTPUTS[s["role"]],"controller_owned":s["role"]=="verifier",
             "check":"independent-controller-gate"} for s in definition["stages"]],"authorized":False}
