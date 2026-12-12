"""Untrusted change proposal validation; no archive extraction or host writes."""
import base64
import binascii
import json

from contracts import res
from . import project, sandbox_policy as sp
from .harness_contract import require_digest

MAX_EXPORT=8*1024*1024

# Trusted image bootstrap runs this only in offline export mode. Candidate
# stdout/stderr go to stderr; the export stream is untrusted nonetheless.
COLLECTOR=r"""
import base64,stat,subprocess
code=subprocess.run(sys.argv[2:],env={"PATH":"/usr/local/bin:/usr/bin:/bin",
 "HOME":"/tmp","TMPDIR":"/tmp","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"},
 stdin=subprocess.DEVNULL,stdout=sys.stderr,stderr=sys.stderr).returncode
if code: sys.exit(code if code>0 else 128-code)
records=[]
total=0
for scope in config["writable"]:
    base=Path("/workspace")/scope
    for directory,dirs,files in os.walk(base,followlinks=False):
        for name in dirs+files:
            path=Path(directory)/name
            mode=path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise RuntimeError("Nonregular export entry")
            if stat.S_ISDIR(mode):continue
            if path.stat().st_nlink!=1 or len(records)>=4096:
                raise RuntimeError("Invalid export entry")
            with path.open("rb") as stream: data=stream.read(8*1024*1024+1)
            total+=len(data)
            if total>8*1024*1024:raise RuntimeError("Export budget exceeded")
            records.append({"path":str(path.relative_to("/workspace")),
                            "data":base64.b64encode(data).decode("ascii"),
                            "executable":bool(mode&0o111)})
print(json.dumps({"version":1,"files":records},separators=(",",":")),flush=True)
"""

def proposal(raw,snapshot,grant,digest):
    require_digest(digest)
    if not isinstance(raw,bytes) or len(raw)>MAX_EXPORT:
        raise res.ContractError("Export exceeds byte limit")
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:raise res.ContractError("Duplicate export JSON key")
            d[k]=v
        return d
    try:
        doc=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise res.ContractError("Invalid export JSON") from exc
    if not isinstance(doc,dict) or set(doc)!={"version","files"} or type(doc["version"]) is not int or doc["version"]!=1 or not isinstance(doc["files"],list) or len(doc["files"])>sp.MAX_FILES:
        raise res.ContractError("Invalid export envelope")
    old={p:project.read_bytes(snapshot,p,sp.MAX_FILE) for p in grant.files if any(p.startswith(w+"/") for w in grant.writable)}
    seen=set()
    changes=[]
    total=0
    for f in doc["files"]:
        if not isinstance(f,dict) or set(f)!={"path","data","executable"} or type(f["executable"]) is not bool or not isinstance(f["data"],str):
            raise res.ContractError("Invalid exported file")
        name=sp.safe_path(f["path"])
        if not any(name.startswith(w+"/") for w in grant.writable) or name.casefold() in seen:
            raise res.ContractError("Export path outside writable scope or duplicate")
        seen.add(name.casefold())
        if any(sp.overlap(name,p) and name!=p for p in grant.files):
            raise res.ContractError("Export conflicts with original path")
        if any(sp.overlap(name,c["path"]) for c in changes):
            raise res.ContractError("Export path overlap")
        try:
            data=base64.b64decode(f["data"],validate=True)
        except (ValueError,binascii.Error) as exc:
            raise res.ContractError("Invalid exported bytes") from exc
        total+=len(data)
        if total>MAX_EXPORT or len(data)>sp.MAX_FILE:
            raise res.ContractError("Decoded export exceeds limit")
        previous=old.pop(name,None)
        if previous==data and bool((snapshot/name).stat().st_mode&0o111)==f["executable"]:
            continue
        changes.append({"path":name,"operation":"add" if previous is None else "replace",
                        "before_sha256":None if previous is None else project.digest(previous),
                        "after_sha256":project.digest(data),"data":f["data"],"executable":f["executable"]})
    for name,data in old.items():
        changes.append({"path":name,"operation":"delete","before_sha256":project.digest(data),
                        "after_sha256":None,"data":None,"executable":False})
    return {"version":1,"base_snapshot":digest,"changes":sorted(changes,key=lambda x:x["path"]),
            "authorized":False,"provenance":"untrusted workload proposal, not verified patch or approval"}
