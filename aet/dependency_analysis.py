"""Bounded static import analysis over explicitly selected files.

Python AST and pinned upstream TypeScript parser; never execute or import source.
Resolution is deliberately limited to the selected inventory and explicit roots.
Unresolved/dynamic/ambiguous edges stay visible; no verification may be omitted.
"""
import ast
import base64
import hashlib
from importlib.resources import files
import json
import os
import re
from pathlib import Path
import posixpath
import shutil
import subprocess
import tarfile
import tempfile
from contracts import res
from . import project,sandbox_policy as sp

TS_VERSION="5.8.3"
TS_INTEGRITY="p1diW6TqL9L07nNxvRMM7hMMw4c5XOo/1ibL4aAIGmSAt9slTE1Xgw5KWuof2uTOvCg9BY7ZRi+GaF+7sfgPeQ=="
EXTENSIONS=(".ts",".tsx",".js",".jsx",".mts",".cts",".mjs",".cjs")
MAX_FILES=128
MAX_FILE=128*1024
MAX_TOTAL=2*1024*1024

def capture(root,paths):
    if not isinstance(paths,(list,tuple)) or not 1<=len(paths)<=MAX_FILES:raise res.ContractError("Select 1–128 source paths")
    seen=set();sources={};total=0
    for path in paths:
        sp.safe_path(path)
        if path.casefold() in seen or not path.endswith((".py",*EXTENSIONS)):
            raise res.ContractError("Duplicate or unsupported source file")
        seen.add(path.casefold())
        if project.path_at(root,path).stat().st_nlink!=1:raise res.ContractError("Hardlinked source file")
        raw=project.read_bytes(root,path,MAX_FILE)
        total+=len(raw)
        if total>MAX_TOTAL or b"\0" in raw:raise res.ContractError("Source capture budget exceeded or binary input")
        try:sources[path]=raw.decode("utf-8")
        except UnicodeError as exc:raise res.ContractError("Source must be UTF-8") from exc
    return sources

def python_imports(source):
    try:tree=ast.parse(source)
    except (SyntaxError,ValueError,RecursionError):return {"imports":[],"dynamic":True,"error":True}
    imports=[];dynamic=False
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            imports.extend({"specifier":a.name,"line":n.lineno,"kind":"import"} for a in n.names)
        elif isinstance(n,ast.ImportFrom):
            prefix="."*n.level+(n.module or "")
            imports.append({"specifier":prefix,"line":n.lineno,"kind":"from","members":[a.name for a in n.names]})
        elif isinstance(n,ast.Call) and ((isinstance(n.func,ast.Name) and n.func.id in ("__import__","import_module")) or
              (isinstance(n.func,ast.Attribute) and n.func.attr=="import_module")):
            dynamic=True
    return {"imports":imports,"dynamic":dynamic,"error":False}

def typescript_imports(root,sources,archive):
    if archive is None:raise res.ContractError("TypeScript parsing requires approved TypeScript 5.8.3 archive")
    path=sp.external_path(archive,root)
    with path.open("rb") as stream:raw=stream.read(8*1024*1024+1)
    if len(raw)>8*1024*1024 or base64.b64encode(hashlib.sha512(raw).digest()).decode()!=TS_INTEGRITY:
        raise res.ContractError("TypeScript archive integrity mismatch")
    node=shutil.which("node")
    if not node:raise res.ContractError("Trusted Node runtime unavailable")
    with tempfile.TemporaryDirectory(prefix="aet-ts-") as tmp:
        import io
        try:
            with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tar:
                member=tar.getmember("package/lib/typescript.js")
                if not member.isfile() or member.size>16*1024*1024:raise res.ContractError("Invalid compiler member")
                compiler=Path(tmp)/"typescript.cjs"
                with tar.extractfile(member) as stream:compiler.write_bytes(stream.read())
        except (tarfile.TarError,KeyError,OSError) as exc:raise res.ContractError("Cannot read pinned compiler") from exc
        script=Path(tmp)/"parse.cjs";script.write_bytes(files("aet").joinpath("dependency_parser.cjs").read_bytes())
        env={k:os.environ[k] for k in ("SYSTEMROOT","WINDIR","PATH") if k in os.environ}
        env.update(HOME=tmp,TMPDIR=tmp)
        try:
            p=subprocess.run([node,"--max-old-space-size=256",str(script),str(compiler)],input=project.json_bytes(sources),
                             capture_output=True,cwd=tmp,env=env,timeout=20,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:raise res.ContractError("TypeScript parser failed") from exc
        if p.returncode or len(p.stdout)>MAX_TOTAL:raise res.ContractError("TypeScript parser failed or excessive output")
        try:result=json.loads(p.stdout)
        except ValueError as exc:raise res.ContractError("Invalid compiler response") from exc
        if set(result)!=set(sources):raise res.ContractError("Compiler response inventory mismatch")
        return result

def python_module(path,roots):
    candidates=[]
    for root in roots:
        prefix="" if root=="." else root+"/"
        if path.startswith(prefix):
            stem=path[len(prefix):-3]
            if stem.endswith("/__init__"):stem=stem[:-9]
            if stem and stem!="__init__":candidates.append(stem.replace("/","."))
    return candidates

def resolve(path,entry,inventory,modules,roots):
    spec=entry["specifier"]
    if path.endswith(".py"):
        names=[]
        if spec.startswith("."):
            level=len(spec)-len(spec.lstrip("."))
            for current in python_module(path,roots):
                package=current.split(".") if path.endswith("/__init__.py") else current.split(".")[:-1]
                if level>len(package):continue
                name=".".join(package[:len(package)-level+1]+([spec[level:]] if spec[level:] else []))
                names.append(name)
        else:names=[spec]
        # from package import member may resolve a selected submodule; include package.
        names+= [name+"."+member for name in list(names) for member in entry.get("members",[]) if member!="*"]
        return sorted({p for name in names for p in modules.get(name,[]) if p!=path})
    if not spec.startswith(("./","../")):return []
    target=posixpath.normpath(posixpath.join(posixpath.dirname(path),spec))
    if target.startswith("../") or target=="..":return []
    candidates={target,*[target+ext for ext in EXTENSIONS],*[target+"/index"+ext for ext in EXTENSIONS]}
    if target.endswith((".js",".jsx",".mjs",".cjs")):
        candidates.update({target.rsplit(".",1)[0]+ext for ext in (".ts",".tsx",".mts",".cts")})
    return sorted(inventory.intersection(candidates)-{path})

def analyze(root,paths,*,python_roots=(".",),typescript_archive=None):
    root=project.root_path(root)
    if not isinstance(python_roots,(list,tuple)) or not 1<=len(python_roots)<=16:
        raise res.ContractError("Invalid Python import roots")
    for location in python_roots:res.portable_path(location)
    sources=capture(root,paths)
    ts={p:s for p,s in sources.items() if not p.endswith(".py")}
    parsed=typescript_imports(root,ts,typescript_archive) if ts else {}
    modules={}
    for path,source in sources.items():
        if path.endswith(".py"):
            parsed[path]=python_imports(source)
            for name in python_module(path,python_roots):modules.setdefault(name,[]).append(path)
    edges=[];unresolved=[];incomplete=[]
    for path in sorted(parsed):
        result=parsed[path]
        if result["dynamic"] or result["error"]:incomplete.append(path)
        for entry in result["imports"]:
            targets=resolve(path,entry,set(sources),modules,python_roots)
            if not targets:unresolved.append({"from":path,**entry})
            else:
                edges.extend({"from":path,"to":target,"specifier":entry["specifier"],"line":entry["line"],"kind":entry["kind"]} for target in targets)
                if len(targets)>1:incomplete.append(path)
            if len(edges)+len(unresolved)>8192:raise res.ContractError("Dependency graph edge budget exceeded")
    result={"version":1,"files":{p:"sha256:"+project.digest(s.encode()) for p,s in sorted(sources.items())},
            "python_roots":list(python_roots),"typescript_version":TS_VERSION if ts else None,
            "typescript_integrity":"sha512-"+TS_INTEGRITY if ts else None,"edges":edges,
            "unresolved":unresolved,"incomplete":sorted(set(incomplete)),"authorized":False,
            "limitations":["Explicit inventory only; not a complete runtime dependency graph.",
             "Python dynamic imports, TS aliases, external packages and unresolved imports are not resolved."]}
    result["analysis_sha256"]="sha256:"+project.digest(project.json_bytes(result))
    return result


def validate(root,report):
    """Reject stale or malformed analysis before using it for context selection."""
    keys={"version","files","python_roots","typescript_version","typescript_integrity","edges","unresolved","incomplete","authorized","limitations","analysis_sha256"}
    if not isinstance(report,dict) or set(report)!=keys or type(report["version"]) is not int or report["version"]!=1 or report["authorized"] is not False:
        raise res.ContractError("Invalid dependency analysis")
    expected="sha256:"+project.digest(project.json_bytes({k:v for k,v in report.items() if k!="analysis_sha256"}))
    if report["analysis_sha256"]!=expected:raise res.ContractError("Dependency analysis digest mismatch")
    if not isinstance(report["files"],dict):raise res.ContractError("Invalid analysis inventory")
    current=capture(project.root_path(root),list(report["files"]))
    if {p:"sha256:"+project.digest(s.encode()) for p,s in current.items()}!=report["files"]:
        raise res.ContractError("Dependency analysis stale")
    inventory=set(current)
    if not isinstance(report["edges"],list) or not isinstance(report["unresolved"],list) or len(report["edges"])+len(report["unresolved"])>8192:
        raise res.ContractError("Invalid analysis edges")
    for e in report["edges"]:
        if not isinstance(e,dict) or set(e)!={"from","to","specifier","line","kind"} or e["from"] not in inventory or e["to"] not in inventory or type(e["line"]) is not int or e["line"]<1:
            raise res.ContractError("Invalid resolved import edge")
    if not isinstance(report["incomplete"],list) or any(p not in inventory for p in report["incomplete"]):
        raise res.ContractError("Invalid analysis incomplete inventory")
    return report
