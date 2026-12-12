"""Strict, versioned role output contracts. Agent assertions are not evidence."""
import json
from importlib.resources import files
from jsonschema import Draft202012Validator
from contracts.res import ContractError, portable_path
from .harness import Role

def schema():
    try:
        return json.loads(files("aet_schema_data").joinpath("harness-v2.schema.json").read_text(encoding="utf-8"))
    except ModuleNotFoundError:
        from pathlib import Path
        return json.loads((Path(__file__).resolve().parents[1]/"schemas/harness-v2.schema.json").read_text(encoding="utf-8"))

def validate_payload(req,payload):
    try:
        if len(json.dumps(payload,ensure_ascii=True,allow_nan=False).encode("ascii"))>1024*1024:
            raise ContractError("Structured result exceeds limit")
    except (TypeError,ValueError,RecursionError) as exc:
        raise ContractError("Invalid structured result data") from exc
    validator=Draft202012Validator(schema())
    if not validator.is_valid(payload):
        raise ContractError("Invalid structured harness payload")
    if payload["role"]!=req.role.value:
        raise ContractError("Harness payload role mismatch")
    if req.role is Role.EXPLORER:
        from .exploration import validate_shape
        validate_shape(payload)
        return payload
    if req.role is Role.IMPLEMENTER:
        paths=payload["changed_paths"]
        if len({path.casefold() for path in paths})!=len(paths):
            raise ContractError("Duplicate claimed changed paths")
    else:
        paths=[finding["path"] for finding in payload["findings"] if finding["path"] is not None]
    for path in paths:
        portable_path(path)
        if path==".":
            raise ContractError("Expected a relative file path")
    if req.role is Role.REVIEWER:
        ids=[entry["id"] for entry in payload["criteria"]]
        if len(ids)!=len(set(ids)) or set(ids)!={key for key,_ in req.context.criteria}:
            raise ContractError("Review must cover every criterion exactly once")
        allowed=set(req.context.evidence)
        if any(not set(entry["evidence"])<=allowed for entry in payload["criteria"]):
            raise ContractError("Review cites unavailable evidence")
        if payload["verdict"]=="pass" and (
                any(entry["status"]!="passed" or not entry["evidence"] for entry in payload["criteria"]) or
                any(f["severity"]=="blocking" for f in payload["findings"])):
            raise ContractError("Inconsistent passing review")
    return payload

def parse_payload(text):
    if not isinstance(text,str) or len(text.encode("utf-8"))>1024*1024:
        raise ContractError("Harness payload exceeds limit")
    def pairs(items):
        obj={}
        for k,v in items:
            if k in obj:
                raise ContractError("Duplicate output key")
            obj[k]=v
        return obj
    try:
        value=json.loads(text,object_pairs_hook=pairs)
        json.dumps(value,allow_nan=False)
    except (ValueError,RecursionError) as exc:
        raise ContractError("Invalid structured output JSON") from exc
    return value
