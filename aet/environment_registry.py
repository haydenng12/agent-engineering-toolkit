"""Operator-owned image profiles for service containers.

An image profile is an explicit trust grant, not an inference from a candidate
Compose file. No arbitrary Docker arguments or environment inherited.
"""
import re
import base64
import hashlib
import hmac
import json
from urllib.parse import urlsplit
from contracts import res
from . import sandbox_policy as sp
from .harness_contract import require_int,require_text

KEYS={"memory_mib":(64,2048),"cpu_millicores":(100,2000),"pids":(8,256),"disk_mib":(16,1024)}
def parse(raw):
    doc=res.parse_yaml(raw)
    if not isinstance(doc,dict) or set(doc)!={"version","profiles"} or type(doc["version"]) is not int or doc["version"]!=1 or not isinstance(doc["profiles"],list) or len(doc["profiles"])>32:
        raise res.ContractError("Invalid service image registry")
    result={}
    for p in doc["profiles"]:
        if not isinstance(p,dict) or not {"image","argv","port","probe","bindings","resources"}<=set(p) or set(p)-{"image","argv","port","probe","bindings","resources","environment","references"}:
            raise res.ContractError("Invalid image profile")
        image=p["image"]
        if not isinstance(image,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",image) or image in result:
            raise res.ContractError("Expected unique exact image ID")
        from .sandbox import command
        argv=command(p["argv"])
        if not argv[0].startswith("/") or "{" in argv[0] or "}" in argv[0]:
            raise res.ContractError("Profile requires absolute fixed executable")
        for arg in argv[1:]:
            if "{" in arg.replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}","") or "}" in arg.replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}",""):
                raise res.ContractError("Unsupported service argument placeholder")
        require_int(p["port"],"profile port",1024,65535)
        references=p.get("references",[])
        if not isinstance(references,list) or len(references)>16 or any(not isinstance(r,str) or not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]{0,200}",r) for r in references) or len(set(references))!=len(references) or any(r in q.get("references",[]) for r in references for q in result.values()):
            raise res.ContractError("Invalid or duplicate approved image reference")
        probe=p["probe"]
        if not isinstance(probe,dict) or not {"kind","path"}<=set(probe) or set(probe)-{"kind","path","argv"} or probe["kind"] not in ("tcp","http","exec"):
            raise res.ContractError("Invalid service probe")
        if probe["kind"]=="tcp" and probe["path"] is not None or probe["kind"]=="http" and (not isinstance(probe["path"],str) or not re.fullmatch(r"/[A-Za-z0-9/_-]{0,128}",probe["path"])):
            raise res.ContractError("Invalid service probe path")
        if probe["kind"]=="exec":
            args=command(probe.get("argv"))
            if probe["path"] is not None or not args[0].startswith("/") or any("{" in a.replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}","") or "}" in a.replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}","") for a in args):
                raise res.ContractError("Invalid trusted functional probe")
        elif "argv" in probe:raise res.ContractError("Unexpected probe command")
        b=p["bindings"]
        if not isinstance(b,dict) or not 1<=len(b)<=8:
            raise res.ContractError("Invalid profile bindings")
        for output,entry in b.items():
            if not isinstance(output,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}",output) or not isinstance(entry,dict) or set(entry)!={"variable","value"}:
                raise res.ContractError("Invalid profile binding")
            if not isinstance(entry["variable"],str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}",entry["variable"]) or entry["variable"] in {"PATH","HOME","TMPDIR","LD_PRELOAD","LD_LIBRARY_PATH","PYTHONPATH","NODE_OPTIONS","BASH_ENV","ENV","PYTHONHOME"} or entry["variable"].startswith(("DOCKER_","GIT_","AWS_","PIP_","UV_","NPM_","YARN_","POETRY_")):
                raise res.ContractError("Unsafe binding variable")
            require_text(entry["value"],"binding template",512)
            if "{" in entry["value"].replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}","") or "}" in entry["value"].replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}",""):
                raise res.ContractError("Unsupported binding placeholder")
        environment=p.get("environment",{})
        if not isinstance(environment,dict) or len(environment)>32:raise res.ContractError("Invalid profile environment")
        for key,value in environment.items():
            if not isinstance(key,str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}",key) or key in {"PATH","HOME","TMPDIR","LD_PRELOAD","LD_LIBRARY_PATH","PYTHONPATH","NODE_OPTIONS","BASH_ENV","ENV","PYTHONHOME"} or key.startswith(("DOCKER_","GIT_","AWS_")):
                raise res.ContractError("Unsafe profile environment name")
            require_text(value,"service environment template",1024)
            rest=value.replace("{port}","").replace("{password}","").replace("{run_secret}","").replace("{anon_key}","")
            if "{" in rest or "}" in rest:raise res.ContractError("Unsupported service environment placeholder")
        resources=p["resources"]
        if not isinstance(resources,dict) or set(resources)!=set(KEYS):
            raise res.ContractError("Invalid service resource limits")
        for k,(lo,hi) in KEYS.items():require_int(resources[k],k,lo,hi)
        if resources["disk_mib"]>resources["memory_mib"]:raise res.ContractError("Service scratch exceeds memory")
        result[image]=p
    return result

def load(path,root):
    if path is None:return {}
    with sp.external_path(path,root).open("rb") as f:return parse(f.read(res.MAX_BYTES+1))

def anon_key(secret):
    def b64(raw):return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    payload=b64(b'{"alg":"HS256","typ":"JWT"}')+"."+b64(b'{"role":"anon","iss":"supabase","exp":4102444800}')
    return payload+"."+b64(hmac.new(secret.encode(),payload.encode(),hashlib.sha256).digest())

def render(value,port,password,run_secret=None):
    value=value.replace("{port}",str(port)).replace("{password}",password)
    if run_secret is not None:
        value=value.replace("{run_secret}",run_secret).replace("{anon_key}",anon_key(run_secret))
    return value
