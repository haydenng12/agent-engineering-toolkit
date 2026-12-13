"""Operator-owned sandbox grant, independent of repository declarations."""
from dataclasses import dataclass
from pathlib import Path
import re
import stat

from contracts import res
from . import project
from .harness import Role
from .harness_contract import require_int

MIB=1024*1024
MAX_FILES=4096
MAX_SOURCE=64*MIB
MAX_FILE=8*MIB
DENY={".git",".engineering",".ssh",".aws",".azure",".gnupg","node_modules",
      ".venv","__pycache__","credentials","secrets","id_rsa","id_ed25519"}

@dataclass(frozen=True)
class Grant:
    image: str
    runtime: str
    roles: tuple
    files: tuple
    writable: tuple
    seconds: int
    cleanup_seconds: int
    memory_mib: int
    cpu_millicores: int
    pids: int
    disk_mib: int
    log_mib: int

def safe_path(value):
    if not isinstance(value,str):
        raise res.ContractError("Expected relative source path")
    res.portable_path(value)
    parts=value.casefold().split("/")
    if value=="." or any(p in DENY or p.startswith((".env",".aet-")) or
                         p.endswith((".pem",".key",".p12",".pfx")) or
                         "secret" in p or "credential" in p for p in parts):
        raise res.ContractError("Excluded source or writable path")
    if any(c in value for c in ",:"):
        raise res.ContractError("Unsupported mount path")
    return value

def overlap(a,b):
    a,b=a.casefold(),b.casefold()
    return a==b or a.startswith(b+"/") or b.startswith(a+"/")

def paths(value, maximum):
    if not isinstance(value,list) or len(value)>maximum:
        raise res.ContractError("Invalid path collection")
    result=tuple(safe_path(p) for p in value)
    if len(set(p.casefold() for p in result))!=len(result):
        raise res.ContractError("Duplicate paths")
    return result

def parse(raw):
    d=res.parse_yaml(raw)
    required={"version","image","runtime","roles","files","writable","seconds","cleanup_seconds",
              "memory_mib","cpu_millicores","pids","disk_mib","log_mib"}
    if not isinstance(d,dict) or set(d)!=required or type(d["version"]) is not int or d["version"]!=1:
        raise res.ContractError("Invalid sandbox grant")
    if not isinstance(d["image"],str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",d["image"]):
        raise res.ContractError("Approve an exact local image ID, not a mutable tag")
    if d["runtime"] not in ("runc","runsc"):
        raise res.ContractError("Unsupported sandbox runtime")
    try:
        if not isinstance(d["roles"],list) or not d["roles"]:
            raise ValueError()
        roles=tuple(Role(r) for r in d["roles"])
    except (ValueError,TypeError) as exc:
        raise res.ContractError("Invalid sandbox roles") from exc
    if len(set(roles))!=len(roles):
        raise res.ContractError("Duplicate roles")
    files=paths(d["files"],MAX_FILES)
    writable=paths(d["writable"],32)
    if not files or any(overlap(a,b) for i,a in enumerate(files) for b in files[i+1:]):
        raise res.ContractError("Source files must be non-overlapping")
    if any(overlap(a,b) for i,a in enumerate(writable) for b in writable[i+1:]):
        raise res.ContractError("Writable directories must be non-overlapping")
    protected=(".engineering",".github/workflows","AGENTS.md")
    if any(overlap(a,b) for a in writable for b in protected):
        raise res.ContractError("Cannot grant writable protected paths")
    if any(not any(p.startswith(w+"/") for p in files) for w in writable):
        raise res.ContractError("Writable directories must contain approved source files")
    for k,lo,hi in (("seconds",1,3600),("cleanup_seconds",5,120),("memory_mib",64,16384),
                    ("cpu_millicores",100,8000),("pids",8,1024),("disk_mib",16,2048),("log_mib",1,64)):
        require_int(d[k],k,lo,hi)
    if d["disk_mib"]>d["memory_mib"] or d["disk_mib"]<len(writable)+8:
        raise res.ContractError("Scratch budget must fit memory and mount allocation")
    return Grant(d["image"],d["runtime"],roles,files,writable,*(d[k] for k in
                 ("seconds","cleanup_seconds","memory_mib","cpu_millicores","pids","disk_mib","log_mib")))

def validate_grant(grant):
    if not isinstance(grant,Grant):
        raise res.ContractError("Invalid external grant object")
    from dataclasses import asdict
    return parse(project.json_bytes({"version":1,**asdict(grant)}))

def external_path(path, root):
    root=Path(root).resolve(strict=True)
    p=Path(path).absolute()
    if any(q.is_symlink() or (hasattr(q,"is_junction") and q.is_junction()) for q in (p,*p.parents)):
        raise res.ContractError("Symlinked operator path")
    resolved=p.resolve()
    if resolved.is_relative_to(root) or root.is_relative_to(resolved):
        raise res.ContractError("Operator state/grant must be separate from project")
    return resolved

def load(path,root):
    p=external_path(path,root)
    with p.open("rb") as f:
        return parse(f.read(res.MAX_BYTES+1))

def effective(grant,bundle,role):
    """Deny wins; incomplete policy is permitted only for offline read-only exploration."""
    if not isinstance(role,Role) or role not in grant.roles:
        raise res.ContractError("Role not approved by operator")
    policy=bundle["policy"]
    required=("sandbox","network","writable_paths","protected_paths","environment_allowlist",
              "budgets","production_access","approval_authority")
    for key in required:
        r=policy[key]
        if r["status"]!="confirmed" and role is not Role.EXPLORER:
            raise res.ContractError("Unconfirmed repository policy: "+key)
    def confirmed(key):
        r=policy[key]
        return r["value"] if r["status"]=="confirmed" else None
    if confirmed("sandbox") not in (None,"hardened-container"):
        raise res.ContractError("Repository requires stronger sandbox")
    network=confirmed("network")
    if network and network["allowed_hosts"]:
        raise res.ContractError("Mediated network is not implemented; refusing requested egress")
    if confirmed("production_access") not in (None,"forbidden"):
        raise res.ContractError("Production access is forbidden")
    writable=grant.writable if role is Role.IMPLEMENTER else ()
    allowed=confirmed("writable_paths") or []
    protected=confirmed("protected_paths") or []
    if any(not any(w==a or w.startswith(a+"/") for a in allowed) or any(overlap(w,p) for p in protected) for w in writable):
        raise res.ContractError("External write grant exceeds repository policy or overlaps protection")
    b=confirmed("budgets")
    values={}
    for field,requested in (("seconds","command_seconds"),("cleanup_seconds","cleanup_seconds"),
                            ("memory_mib","memory_mib"),("cpu_millicores","cpu_millicores"),
                            ("pids","pids"),("disk_mib","disk_mib"),("log_mib","log_mib")):
        values[field]=min(getattr(grant,field),b[requested]) if b else getattr(grant,field)
    if b:
        values["seconds"]=min(values["seconds"],b["run_seconds"])
    if (values["disk_mib"]<len(writable)+8 or values["disk_mib"]>values["memory_mib"] or
            values["cleanup_seconds"]<5 or values["pids"]<8 or values["memory_mib"]<64 or
            values["cpu_millicores"]<100 or values["log_mib"]<1):
        raise res.ContractError("Effective resource budget unsupported")
    from dataclasses import replace
    return replace(grant,writable=writable,**values)

def snapshot(root,grant,dest):
    """Copy only explicitly approved regular files; no Git hooks or recursive discovery."""
    dest.mkdir(mode=0o700)
    records=[]
    total=0
    for name in sorted(grant.files):
        source=project.path_at(root,name)
        before=source.stat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
            raise res.ContractError("Source must be a regular non-hardlinked file")
        raw=project.read_bytes(root,name,MAX_FILE)
        after=source.stat()
        if (before.st_ino,before.st_dev,before.st_size,before.st_mtime_ns)!=(after.st_ino,after.st_dev,after.st_size,after.st_mtime_ns):
            raise res.ContractError("Source changed during snapshot")
        total+=len(raw)
        if total>min(MAX_SOURCE,grant.disk_mib*MIB):
            raise res.ContractError("Source snapshot exceeds approved budget")
        target=dest/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw)
        mode=0o555 if before.st_mode&0o111 else 0o444
        target.chmod(mode)
        records.append({"path":name,"sha256":project.digest(raw),"mode":mode,"size":len(raw)})
    # Parent state directory remains 0700; container can traverse mounted root only.
    for p in sorted(dest.rglob("*"),reverse=True):
        if p.is_dir():
            p.chmod(0o555)
    dest.chmod(0o555)
    return {"files":records,"sha256":"sha256:"+project.digest(project.json_bytes(records))}
