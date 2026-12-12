"""Explicit, immutable, content-addressed working artifact intake.

This is operator storage, not proof a prior stage ran or succeeded.
"""
from pathlib import Path
import stat
from filelock import FileLock,Timeout
from contracts import res
from . import project,sandbox_policy as sp
from .harness_contract import require_digest
from .transactions import fsync_dir

MAX_BYTES=64*1024

def filename(identity):
    require_digest(identity)
    return "sha256-"+identity[7:]+".txt"

def text(raw):
    if not raw or len(raw)>MAX_BYTES or b"\0" in raw:
        raise res.ContractError("Working artifact must be bounded nonempty text")
    try:raw.decode("utf-8")
    except UnicodeError as exc:raise res.ContractError("Working artifact must be UTF-8") from exc
    return raw

def file_bytes(path):
    info=path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise res.ContractError("Artifact must be a regular non-hardlinked file")
    with path.open("rb") as stream:return text(stream.read(MAX_BYTES+1))

def capture(root,source):
    return file_bytes(sp.external_path(source,project.root_path(root)))

def plan(root,source):
    raw=capture(root,source)
    identity="sha256:"+project.digest(raw)
    return {"artifact_sha256":identity,"bytes":len(raw),"filename":filename(identity),"authorized":False}

def read(store,identity):
    raw=file_bytes(project.path_at(project.root_path(store),filename(identity)))
    if "sha256:"+project.digest(raw)!=identity:
        raise res.ContractError("Working artifact identity mismatch")
    return raw

def inspect(root,store,identity):
    raw=read(sp.external_path(store,project.root_path(root)),identity)
    return {"artifact_sha256":identity,"bytes":len(raw),"filename":filename(identity),"authorized":False}

def add(root,store,source,approved_digest):
    require_digest(approved_digest)
    root=project.root_path(root)
    raw=capture(root,source)
    if "sha256:"+project.digest(raw)!=approved_digest:raise res.ContractError("Artifact changed after approval")
    store=project.root_path(sp.external_path(store,root))
    path=project.path_at(store,filename(approved_digest))
    lock=project.path_at(store,".aet-artifacts.lock")
    try:
        with FileLock(str(lock),timeout=0):
            reused=path.exists()
            if reused:
                if read(store,approved_digest)!=raw:raise res.ContractError("Existing artifact content mismatch")
            else:
                project.atomic_write(path,raw)
                fsync_dir(store)
                if read(store,approved_digest)!=raw:raise res.ContractError("Artifact publication mismatch")
    except Timeout as exc:raise res.ContractError("Another artifact publication is active") from exc
    return {"artifact_sha256":approved_digest,"bytes":len(raw),"filename":path.name,"reused":reused,
            "stored":True,"authorized":False}
