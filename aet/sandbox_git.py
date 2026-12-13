"""Approved immutable Git blobs, never checkout/filter/hooks or implicit fetch."""
import os
from pathlib import Path
import re
import shutil
import subprocess

from contracts import res
from . import project, sandbox_policy as sp

def git_read(root,args,limit):
    exe=shutil.which("git",path="/usr/bin:/usr/local/bin:/bin")
    if not exe:
        raise res.ContractError("Trusted Git executable unavailable")
    directory=root/".git"
    if directory.is_symlink() or not directory.is_dir():
        raise res.ContractError("Initial Git snapshot requires a regular .git directory")
    if (directory/"objects/info/alternates").exists() or (directory/"objects/info/http-alternates").exists():
        raise res.ContractError("Git alternate object stores unsupported")
    env={"PATH":"/usr/bin:/usr/local/bin:/bin","HOME":"/nonexistent","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_NO_REPLACE_OBJECTS":"1","GIT_NO_LAZY_FETCH":"1",
         "GIT_TERMINAL_PROMPT":"0","GIT_ALLOW_PROTOCOL":"","LC_ALL":"C"}
    try:
        p=subprocess.run([exe,"--no-optional-locks","--literal-pathspecs","--git-dir",str(directory),*args],
                         cwd=root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=10,check=False)
    except subprocess.TimeoutExpired:
        raise res.ContractError("Git object read timed out") from None
    if p.returncode or len(p.stdout)>limit:
        raise res.ContractError("Git object unavailable or exceeds approved bound")
    return p.stdout

def materialize(root,grant,dest,commit):
    if not isinstance(commit,str) or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",commit):
        raise res.ContractError("Expected full approved Git commit object ID")
    if git_read(root,["cat-file","-t",commit],16).strip()!=b"commit":
        raise res.ContractError("Approved Git object is not a commit")
    dest.mkdir(mode=0o700)
    records=[]
    total=0
    for name in sorted(grant.files):
        raw=git_read(root,["ls-tree","-z",commit,"--",name],4096)
        if not raw.endswith(b"\0") or raw.count(b"\0")!=1:
            raise res.ContractError("Approved path must name exactly one tracked blob")
        meta,sep,path=raw[:-1].partition(b"\t")
        parts=meta.split()
        if not sep or path!=name.encode("utf-8") or len(parts)!=3 or parts[0] not in (b"100644",b"100755") or parts[1]!=b"blob":
            raise res.ContractError("Git symlinks, directories and submodules are excluded")
        oid=parts[2].decode("ascii")
        size=int(git_read(root,["cat-file","-s",oid],32))
        total+=size
        if not 0<=size<=sp.MAX_FILE or total>min(sp.MAX_SOURCE,grant.disk_mib*sp.MIB):
            raise res.ContractError("Git snapshot exceeds approved source budget")
        data=git_read(root,["cat-file","blob",oid],size)
        if len(data)!=size:
            raise res.ContractError("Git blob size mismatch")
        target=dest/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(data)
        mode=0o555 if parts[0]==b"100755" else 0o444
        target.chmod(mode)
        records.append({"path":name,"sha256":project.digest(data),"mode":mode,"size":size})
    for p in sorted(dest.rglob("*"),reverse=True):
        if p.is_dir():p.chmod(0o555)
    dest.chmod(0o555)
    return {"commit":commit,"files":records,"sha256":"sha256:"+project.digest(project.json_bytes(records))}
