"""Operator-owned deterministic copy-only toolchain assembly and exact replay.

BuildKit builds reviewed inputs, never a candidate Dockerfile. Base image and
asset identities are pinned. Restoring an archive does not execute its image.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tarfile
import tempfile
from contracts import res
from . import project,sandbox,sandbox_policy as sp
from .harness_contract import require_digest,require_int
from .transactions import fsync_dir

MAX_ASSETS=256*1024*1024
MAX_ARCHIVE=4*1024*1024*1024
BASE_REF=r"[a-z0-9][a-z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}"

def recipe(raw):
    value=res.parse_yaml(raw)
    if not isinstance(value,dict) or set(value)!={"version","base","base_id","epoch","assets"} or type(value["version"]) is not int or value["version"]!=1:
        raise res.ContractError("Invalid toolchain recipe")
    if not isinstance(value["base"],str) or not re.fullmatch(BASE_REF,value["base"]):
        raise res.ContractError("Toolchain base must have immutable registry digest")
    require_digest(value["base_id"])
    require_int(value["epoch"],"source date epoch",1,2147483647)
    if not isinstance(value["assets"],list) or not 1<=len(value["assets"])<=128:
        raise res.ContractError("Invalid toolchain asset collection")
    targets=[]
    for a in value["assets"]:
        if not isinstance(a,dict) or set(a)!={"source","destination","sha256","executable"} or type(a["executable"]) is not bool:
            raise res.ContractError("Invalid toolchain asset")
        sp.safe_path(a["source"])
        dest=sp.safe_path(a["destination"])
        if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",dest) or any(sp.overlap(dest,p) for p in targets):
            raise res.ContractError("Invalid or overlapping toolchain target")
        require_digest(a["sha256"])
        targets.append(dest)
    return value

def load_recipe(root,path):
    p=sp.external_path(path,root)
    with p.open("rb") as stream:return recipe(stream.read(res.MAX_BYTES+1))

def copy_assets(spec,source,dest):
    total=0
    lines=["FROM "+spec["base"]]
    for i,a in enumerate(spec["assets"]):
        p=project.path_at(source,a["source"])
        info=p.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>MAX_ASSETS-total:
            raise res.ContractError("Invalid toolchain source or aggregate size")
        total+=info.st_size
        h=hashlib.sha256()
        name=f"asset-{i:03}"
        with p.open("rb") as stream,(dest/name).open("xb") as out:
            count=0
            while data:=stream.read(65536):
                count+=len(data)
                if count>info.st_size:raise res.ContractError("Toolchain asset changed")
                h.update(data);out.write(data)
        if count!=info.st_size or "sha256:"+h.hexdigest()!=a["sha256"]:
            raise res.ContractError("Toolchain asset digest mismatch")
        mode=0o555 if a["executable"] else 0o444
        (dest/name).chmod(mode);os.utime(dest/name,(spec["epoch"],spec["epoch"]))
        lines.append("COPY --chown=0:0 --chmod="+oct(mode)[2:]+" "+json.dumps([name,"/opt/aet/"+a["destination"]]))
    (dest/"Dockerfile").write_text("\n".join(lines)+"\n",encoding="utf-8")
    os.utime(dest/"Dockerfile",(spec["epoch"],spec["epoch"]))
    return total

def inspect_archive(path):
    """Read manifest/config only, never extract paths or load unknown tags."""
    if not path.is_file() or path.stat().st_size>MAX_ARCHIVE:
        raise res.ContractError("Image archive missing or exceeds budget")
    try:
        with tarfile.open(path,"r:") as tar:
            entries={}
            for m in tar:
                name=m.name
                if len(entries)>=8192 or name in entries or name.startswith("/") or ".." in name.split("/") or not (m.isfile() or m.isdir()):
                    raise res.ContractError("Unexpected image archive member")
                entries[name]=m
            def read(name,maximum):
                entry=entries.get(name)
                if entry is None or not entry.isfile() or entry.size>maximum:
                    raise res.ContractError("Missing or oversized image metadata")
                with tar.extractfile(entry) as f:return f.read()
            manifest=json.loads(read("manifest.json",1024*1024))
            if not isinstance(manifest,list) or len(manifest)!=1 or manifest[0].get("RepoTags"):
                raise res.ContractError("Expected one untagged image in archive")
            config=read(manifest[0]["Config"],4*1024*1024)
            doc=json.loads(config)
            if doc.get("os")!="linux" or doc.get("config",{}).get("Volumes"):
                raise res.ContractError("Unexpected image OS or implicit volumes")
            return {"image":"sha256:"+project.digest(config),"architecture":doc["architecture"]}
    except (tarfile.TarError,KeyError,TypeError,ValueError) as exc:
        raise res.ContractError("Invalid image archive") from exc

def hash_file(path):
    h=hashlib.sha256()
    total=0
    with path.open("rb") as stream:
        while data:=stream.read(1024*1024):
            total+=len(data)
            if total>MAX_ARCHIVE:raise res.ContractError("Image archive exceeds budget")
            h.update(data)
    return "sha256:"+h.hexdigest(),total

def plan(root,recipe_path,assets):
    root=project.root_path(root)
    spec=load_recipe(root,recipe_path)
    source=sp.external_path(assets,root)
    with tempfile.TemporaryDirectory() as tmp:
        size=copy_assets(spec,source,Path(tmp))
    return {"recipe":spec,"asset_bytes":size,"plan_sha256":"sha256:"+project.digest(project.json_bytes(spec)),
            "authorized":False}

def build(root,state_path,recipe_path,assets,archive,approved_digest):
    root=project.root_path(root)
    approved=plan(root,recipe_path,assets)
    if approved["plan_sha256"]!=approved_digest:raise res.ContractError("Toolchain approval changed")
    state=sandbox.init_state(root,state_path)
    archive=sp.external_path(archive,root)
    if archive.exists():raise res.ContractError("Archive already exists")
    source=sp.external_path(assets,root)
    backend=sandbox.Docker(state)
    spec=approved["recipe"]
    info=json.loads(backend.require(["image","inspect",spec["base"]]))[0]
    if info.get("Id")!=spec["base_id"] or info.get("Os")!="linux" or info["Config"].get("Volumes"):
        raise res.ContractError("Preloaded base identity mismatch")
    # Pinned registry metadata may be resolved by BuildKit. No candidate
    # instructions, RUN, secrets, remote ADD, or unapproved build inputs.
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        work=Path(tmp);context=work/"context";context.mkdir()
        copy_assets(spec,source,context)
        output=work/"image.tar"
        backend.require(["buildx","build","--network=none","--pull=false","--no-cache",
                         "--provenance=false","--sbom=false","--build-arg","SOURCE_DATE_EPOCH="+str(spec["epoch"]),
                         "--output","type=docker,dest="+str(output)+",rewrite-timestamp=true",str(context)],timeout=300)
        record=inspect_archive(output)
        digest,size=hash_file(output)
        # Exclusive creation; no overwrite. Archive may be large, not a candidate output.
        with output.open("rb") as inp,archive.open("xb") as out:
            try:shutil.copyfileobj(inp,out);out.flush();os.fsync(out.fileno())
            except BaseException:
                archive.unlink(missing_ok=True);raise
        fsync_dir(archive.parent)
    return {"version":1,"recipe_sha256":approved_digest,"archive_sha256":digest,"archive_bytes":size,
            **record,"authorized":False}

def restore(root,state_path,archive,lock_path):
    root=project.root_path(root)
    state=sandbox.init_state(root,state_path)
    archive=sp.external_path(archive,root)
    path=sp.external_path(lock_path,root)
    with path.open("rb") as stream:lock=res.parse_yaml(stream.read(res.MAX_BYTES+1))
    if not isinstance(lock,dict) or set(lock)!={"version","recipe_sha256","archive_sha256","archive_bytes","image","architecture","authorized"} or type(lock["version"]) is not int or lock["version"]!=1 or lock["authorized"] is not False:
        raise res.ContractError("Invalid toolchain replay lock")
    for k in ("recipe_sha256","archive_sha256","image"):require_digest(lock[k])
    require_int(lock["archive_bytes"],"archive size",1,MAX_ARCHIVE)
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        copy=Path(tmp)/"image.tar"
        h=hashlib.sha256();size=0
        with archive.open("rb") as inp,copy.open("xb") as out:
            while data:=inp.read(1024*1024):
                size+=len(data)
                if size>lock["archive_bytes"]:raise res.ContractError("Archive size mismatch")
                h.update(data);out.write(data)
        if size!=lock["archive_bytes"] or "sha256:"+h.hexdigest()!=lock["archive_sha256"]:
            raise res.ContractError("Archive digest mismatch")
        if inspect_archive(copy)!={"image":lock["image"],"architecture":lock["architecture"]}:
            raise res.ContractError("Archive image identity mismatch")
        backend=sandbox.Docker(state)
        backend.require(["image","load","--input",str(copy)],timeout=300)
        observed=json.loads(backend.require(["image","inspect",lock["image"]]))[0]
        if observed.get("Id")!=lock["image"]:raise res.ContractError("Restored image mismatch")
    return {"image":lock["image"],"archive_sha256":lock["archive_sha256"],"restored":True,"authorized":False}
