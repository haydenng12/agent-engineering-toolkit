"""Bounded static JSON HTTP mock configuration, never executable."""
import json
import re
from contracts import res

def routes(raw):
    value=res.parse_yaml(raw)
    if not isinstance(value,dict) or set(value)!={"routes"} or not isinstance(value["routes"],list) or len(value["routes"])>32:
        raise res.ContractError("Invalid HTTP mock routes")
    seen=set()
    for route in value["routes"]:
        if not isinstance(route,dict) or set(route)!={"path","status","body"}:
            raise res.ContractError("Invalid HTTP mock route")
        path=route["path"]
        if not isinstance(path,str) or not re.fullmatch(r"/[a-zA-Z0-9/_-]{1,128}",path) or path=="/health" or path in seen:
            raise res.ContractError("Invalid or reserved HTTP mock path")
        if type(route["status"]) is not int or not 200<=route["status"]<=599 or 300<=route["status"]<=399:
            raise res.ContractError("Invalid HTTP mock status")
        try:
            if len(json.dumps(route["body"],allow_nan=False).encode())>4096:
                raise res.ContractError("HTTP mock body too large")
        except (ValueError,TypeError) as exc:raise res.ContractError("Invalid mock body") from exc
        seen.add(path)
    return value["routes"]
