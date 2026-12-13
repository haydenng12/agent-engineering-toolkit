"""Materialize a reviewed proposal into a new private candidate, never the host checkout."""
import base64
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import tempfile
from filelock import FileLock
from contracts import res
from . import project, sandbox as sb, sandbox_policy as sp, sandbox_git as git
from .sandbox_export import MAX_EXPORT
from .harness import Role
from .harness_contract import require_digest
from .transactions import fsync_dir

def validate_changes(doc,grant,baseline):
    if not isinstance(doc,dict) or set(doc)!={"version","base_snapshot","changes","authorized","provenance"} or type(doc["version"]) is not int or doc["version"]!=1 or doc["authorized"] is not False:
        raise res.ContractError("Invalid candidate proposal")
    if not isinstance(doc["changes"],list) or len(doc["changes"])>sp.MAX_FILES:
        raise res.ContractError("Invalid candidate change list")
    old={x["path"]:x for x in baseline["files"]}
    seen=[]
    total=0
    entries=[]
    for item in doc["changes"]:
        if not isinstance(item,dict) or set(item)!={"path","operation","before_sha256","after_sha256","data","executable"} or type(item["executable"]) is not bool:
            raise res.ContractError("Invalid candidate change")
        path=sp.safe_path(item["path"])
        if not any(path.startswith(w+"/") for w in grant.writable) or any(sp.overlap(path,p) for p in seen):
            raise res.ContractError("Overlapping or unauthorized candidate path")
        if any(sp.overlap(path,p) and path!=p for p in old):
            raise res.ContractError("Candidate conflicts with baseline path")
        seen.append(path)
        previous=old.get(path)
        if item["before_sha256"]!=(previous["sha256"] if previous else None):
            raise res.ContractError("Candidate before digest mismatch")
        operation=item["operation"]
        if operation=="delete":
            if not previous or item["data"] is not None or item["after_sha256"] is not None or item["executable"]:
                raise res.ContractError("Invalid deletion")
            data=None
        elif operation in ("add","replace"):
            if (operation=="add")!=(previous is None) or not isinstance(item["data"],str):
                raise res.ContractError("Invalid addition or replacement")
            try:
                data=base64.b64decode(item["data"],validate=True)
            except ValueError as exc:
                raise res.ContractError("Invalid candidate bytes") from exc
            total+=len(data)
            if len(data)>sp.MAX_FILE or total>MAX_EXPORT or project.digest(data)!=item["after_sha256"]:
                raise res.ContractError("Candidate after digest or size mismatch")
        else:
            raise res.ContractError("Unknown candidate operation")
        entries.append((path,data,item["executable"]))
    return entries

def stage(root,state_path,grant,name,*,approved_digest=None,apply=False):
    root=project.root_path(root)
    bundle=project.load(root)
    grant=sp.effective(sp.validate_grant(grant),bundle,Role.IMPLEMENTER)
    state=sb.init_state(root,state_path)
    if not isinstance(name,str) or not re.fullmatch(r"aet-[a-f0-9]{32}",name):
        raise res.ContractError("Invalid run identity")
    run=project.path_at(state,name)
    if not run.is_dir():
        raise res.ContractError("Unknown run")
    with FileLock(str(run/"active.lock"),timeout=0):
        record=json.loads(project.read_bytes(run,"run.json",65536))
        if (record.get("name")!=name or record.get("state")!="closed" or record.get("cleanup_confirmed") is not True
                or record.get("outcome")!="completed" or record.get("role")!="implementer"
                or record.get("project_root")!=str(root)
                or record.get("policy_sha256")!="sha256:"+project.digest(project.json_bytes(bundle["policy"]))
                or record.get("grant_sha256")!="sha256:"+project.digest(project.json_bytes(asdict(grant)))):
            raise res.ContractError("Run not eligible or effective grant/project changed")
        raw=project.read_bytes(run,"proposal.json",2*MAX_EXPORT)
        digest="sha256:"+project.digest(raw)
        if digest!=record.get("proposal_sha256"):
            raise res.ContractError("Proposal digest mismatch")
        if apply:
            require_digest(approved_digest)
            if approved_digest!=digest:
                raise res.ContractError("Explicit approval must bind exact proposal digest")
        doc=json.loads(raw)
        if doc.get("base_snapshot")!=record.get("snapshot"):
            raise res.ContractError("Proposal baseline mismatch")
        dest=run/"candidate"
        if dest.exists() or dest.is_symlink():
            raise res.ContractError("Candidate already exists")
        # Work in private state. No in-place writes, no checkout hooks, no execution.
        temp=Path(tempfile.mkdtemp(prefix="candidate-",dir=run))
        source=temp/"tree"
        try:
            if record.get("git_commit"):
                baseline=git.materialize(root,grant,source,record["git_commit"])
            else:
                baseline=sp.snapshot(root,grant,source)
            if baseline["sha256"]!=record["snapshot"]:
                raise res.ContractError("Original source snapshot no longer matches")
            entries=validate_changes(doc,grant,baseline)
            result={"run":name,"proposal_sha256":digest,"base_snapshot":baseline["sha256"],
                    "changes":[{"path":p,"operation":"delete" if d is None else "write"} for p,d,_ in entries],
                    "applied":False,"authorized":False}
            if not apply:return result
            for directory in [source,*[p for p in source.rglob("*") if p.is_dir()]]:
                directory.chmod(0o700)
            for path,data,executable in entries:
                target=source/path
                if os.name == "nt" and target.exists():
                    target.chmod(0o600)
                if data is None:
                    target.unlink()
                else:
                    target.parent.mkdir(parents=True,exist_ok=True)
                    if target.exists():target.unlink()
                    target.write_bytes(data)
                    target.chmod(0o500 if executable else 0o400)
                    if project.digest(target.read_bytes())!=project.digest(data):
                        raise res.ContractError("Candidate write verification failed")
            records=[]
            for path in sorted(source.rglob("*")):
                if path.is_file():
                    data=path.read_bytes()
                    records.append({"path":path.relative_to(source).as_posix(),"sha256":project.digest(data),
                                    "executable":bool(path.stat().st_mode&0o111)})
            # Atomic publication; original checkout never changes. Partial candidates
            # remain private and are never used as successful outputs.
            result.update(applied=True,candidate=str(dest),candidate_sha256="sha256:"+project.digest(project.json_bytes(records)))
            source.rename(dest)
            fsync_dir(run)
            return result
        finally:
            sb.remove_snapshot(temp)
