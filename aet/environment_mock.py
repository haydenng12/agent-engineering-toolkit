"""Bounded data-only HTTP mock definitions, never executable."""
import json
import re
from contracts import res

METHODS={"GET","POST","PUT","PATCH","DELETE"}

def response(value):
    if not isinstance(value,dict) or set(value)-{"status","body","delay_ms"} or not {"status","body"}<=set(value):
        raise res.ContractError("Invalid HTTP mock response")
    if type(value["status"]) is not int or not 200<=value["status"]<=599 or 300<=value["status"]<=399 or value["status"] in (204,205,304):
        raise res.ContractError("Invalid HTTP mock status")
    delay=value.get("delay_ms",0)
    if type(delay) is not int or not 0<=delay<=1000:
        raise res.ContractError("Invalid mock delay")
    try:
        if len(json.dumps(value["body"],allow_nan=False).encode())>4096:
            raise res.ContractError("HTTP mock body too large")
    except (ValueError,TypeError) as exc:raise res.ContractError("Invalid mock body") from exc
    return {"status":value["status"],"body":value["body"],"delay_ms":delay}

def routes(raw):
    value=res.parse_yaml(raw)
    if not isinstance(value,dict) or set(value)!={"routes"} or not isinstance(value["routes"],list) or len(value["routes"])>32:
        raise res.ContractError("Invalid HTTP mock routes")
    seen=set()
    result=[]
    for route in value["routes"]:
        if not isinstance(route,dict) or "path" not in route:
            raise res.ContractError("Invalid HTTP mock route")
        path=route["path"]
        method=route.get("method","GET")
        if not isinstance(path,str) or not re.fullmatch(r"/[a-zA-Z0-9/_-]{1,128}",path) or path=="/health" or not isinstance(method,str) or method not in METHODS or (method,path) in seen:
            raise res.ContractError("Invalid or reserved HTTP mock route")
        if "responses" in route:
            if set(route)-{"path","method","responses"} or not isinstance(route["responses"],list) or not 1<=len(route["responses"])<=8:
                raise res.ContractError("Invalid response sequence")
            replies=[response(r) for r in route["responses"]]
        else:
            replies=[response({k:v for k,v in route.items() if k not in ("path","method")})]
        seen.add((method,path))
        result.append({"path":path,"method":method,"responses":replies})
    if len(json.dumps(result,ensure_ascii=True).encode())>16384:
        raise res.ContractError("Mock definition exceeds aggregate budget")
    return result
