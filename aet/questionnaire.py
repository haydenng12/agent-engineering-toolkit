"""Guided, validated configuration with explicit unknowns and batch edits."""
import copy
import json
import sys
from contracts import res
from . import project, transactions


def questions(bundle):
    return [{"domain":d,"field":k,"status":v["status"],"value":v["value"],"reason":v["reason"],
             "value_schema":res.SCHEMA["$defs"][d]["properties"][k]["allOf"][1]["properties"]["value"]}
            for d in res.DOMAINS for k in res.SCHEMA["$defs"][d]["properties"] if k!="schema_version"
            for v in (bundle[d][k],) if v["status"] not in ("confirmed","not_applicable")]


def apply_answers(root, answers, *, apply=False, precondition=None):
    root=project.root_path(root)
    original=project.load(root)
    if precondition is not None:
        precondition(original)
    bundle=copy.deepcopy(original)
    if not isinstance(answers,list) or len(answers)>100:
        raise res.ContractError("Expected a list of up to 100 answer records")
    seen=set()
    for answer in answers:
        if not isinstance(answer,dict) or set(answer)!={"domain","field","record"}:
            raise res.ContractError("Invalid answer record")
        d,k=answer["domain"],answer["field"]
        if not isinstance(d,str) or not isinstance(k,str) or d not in bundle or k=="schema_version" or k not in bundle[d] or (d,k) in seen:
            raise res.ContractError("Unknown or duplicate answer field")
        seen.add((d,k))
        bundle[d][k]=answer["record"]
    res.validate(bundle)
    old=project.readme_bytes(root)
    entries={}
    for d in res.DOMAINS:
        if original[d]!=bundle[d]:
            name=f".engineering/{d}.yaml"
            entries[name]=(project.read_bytes(root,name,res.MAX_BYTES),project.json_bytes(bundle[d]))
    new=project.merged_readme(old,bundle)
    if new!=old:
        entries["README.md"]=(old,new)
    if apply and entries:
        with project.edit_lock(root):
            if project.load(root)!=original:
                raise res.ContractError("Manifest changed since questionnaire")
            if precondition is not None:
                precondition(original)
            transactions.commit_locked(root,entries)
    return {"applied":bool(apply and entries),"changed":sorted(entries),
            "remaining":questions(bundle),"readiness":res.readiness(bundle,"verify"),"authorized":False}


def configure(root, answers_path=None, *, apply=False):
    if answers_path is not None:
        with answers_path.open("rb") as stream:
            data=stream.read(res.MAX_BYTES+1)
        if len(data)>res.MAX_BYTES:
            raise res.ContractError("Answers file too large")
        answers=json.loads(data)
    else:
        bundle=project.load(root)
        answers=[]
        if not sys.stdin.isatty():
            return {"questions":questions(bundle),"applied":False,"authorized":False}
        for q in questions(bundle):
            print(f"\n{q['domain']}.{q['field']} ({q['status']})",file=sys.stderr)
            print(json.dumps(q["value_schema"]),file=sys.stderr)
            if q["value"] is not None:
                print("Proposed value: "+json.dumps(q["value"]),file=sys.stderr)
            print("Enter JSON to confirm, \":accept\" for the proposed value, or Enter to leave unchanged.",file=sys.stderr)
            try:
                raw=input()
                if not raw.strip():
                    continue
                value=q["value"] if raw.strip()==":accept" else json.loads(raw)
                if raw.strip()==":accept" and value is None:
                    raise res.ContractError("No proposed value to accept")
                print("Provenance/source:",file=sys.stderr)
                source=input().strip()
            except (EOFError,KeyboardInterrupt) as exc:
                raise res.ContractError("Questionnaire cancelled; no writes") from exc
            answers.append({"domain":q["domain"],"field":q["field"],"record":{
                "status":"confirmed","value":value,"source":source,"reason":None}})
    return apply_answers(root,answers,apply=apply)
