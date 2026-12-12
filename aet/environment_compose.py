"""Strict data-only import of an explicitly supported Compose subset.

Never invoke arbitrary project Compose files on the host daemon. Extensions
choose trusted built-in service adapters; all other Compose keys are rejected.
"""
import re
from contracts import res

def expand(raw,group,image,registry=None):
    registry=registry or {}
    doc=res.parse_yaml(raw)
    if not isinstance(doc,dict) or set(doc)!={"services"} or not isinstance(doc["services"],dict) or not 1<=len(doc["services"])<=8:
        raise res.ContractError("Unsupported Compose document")
    result=[]
    for name,service in doc["services"].items():
        if not isinstance(name,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,30}",name):
            raise res.ContractError("Invalid Compose service name")
        if not isinstance(service,dict) or not {"image","x-aet-adapter","x-aet-bindings"}<=set(service) or set(service)-{"image","depends_on","x-aet-adapter","x-aet-bindings","x-aet-config"}:
            raise res.ContractError("Unsupported Compose service fields")
        if not ((service["image"]==image and service["x-aet-adapter"] in ("postgres","redis","sqlite","http-mock")) or (service["x-aet-adapter"]=="docker" and service["image"] in registry)):
            raise res.ContractError("Compose image or adapter not approved")
        deps=service.get("depends_on",[])
        if not isinstance(deps,list) or any(not isinstance(d,str) or d not in doc["services"] for d in deps) or len(set(deps))!=len(deps):
            raise res.ContractError("Invalid Compose dependencies")
        bindings=service["x-aet-bindings"]
        if not isinstance(bindings,list) or len(bindings)>8 or any(not isinstance(b,dict) or set(b)!={"output","environment_variable"} or not all(isinstance(v,str) for v in b.values()) for b in bindings):
            raise res.ContractError("Invalid Compose bindings")
        config=service.get("x-aet-config")
        if config is not None:res.portable_path(config)
        result.append({"id":group+"-"+name,"adapter":service["x-aet-adapter"],
                       "depends_on":[group+"-"+d for d in deps],"config":config,
                       "image":service["image"],"readiness":None,"lifecycle":"per-run","secret_refs":[],"bindings":bindings})
    return result
