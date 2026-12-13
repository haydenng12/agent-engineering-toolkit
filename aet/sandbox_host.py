"""Cross-state reservations for one trusted Linux operator.

The ledger is independent of project/state directories. It is not a
multi-user scheduler or an accounting mechanism for unrelated Docker clients.
"""
import json
import os
from pathlib import Path
import re
import stat

from filelock import FileLock
from contracts import res
from . import project
from .transactions import fsync_dir

def ledger():
    p=Path("/tmp")/("aet-operator-"+str(os.getuid()))
    p.mkdir(mode=0o700,exist_ok=True)
    info=p.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
        raise res.ContractError("Unsafe shared operator ledger")
    return p

def validate_name(name):
    if not isinstance(name,str) or not re.fullmatch(r"aet-[a-f0-9]{32}",name):
        raise res.ContractError("Invalid shared run identity")

def validate_amounts(values,maximum):
    if not isinstance(values,dict) or set(values)!=set(maximum):
        raise res.ContractError("Invalid shared resource fields")
    if any(type(v) is not int or v<=0 for v in values.values()):
        raise res.ContractError("Invalid shared resource amount")

def reserve(state,name,values,maximum,*,directory=None):
    validate_name(name)
    validate_amounts(values,maximum)
    d=ledger() if directory is None else directory
    with FileLock(str(d/"lock"),timeout=5):
        total={k:0 for k in maximum}
        for path in d.glob("aet-*.json"):
            if path.is_symlink() or not path.is_file():
                raise res.ContractError("Invalid shared reservation")
            try:
                r=json.loads(project.read_bytes(d,path.name,65536))
            except (ValueError, UnicodeError) :
                raise res.ContractError("Invalid shared reservation JSON") from None
            if not isinstance(r,dict) or set(r)!={"state","name","reservation"} or path.stem!=r["name"]:
                raise res.ContractError("Invalid shared reservation")
            validate_name(r["name"])
            validate_amounts(r["reservation"],maximum)
            for key,value in r["reservation"].items():
                total[key]+=value
        if any(total[k]+values[k]>maximum[k] for k in maximum):
            raise res.ContractError("Cross-state operator resource limit exceeded")
        p=d/(name+".json")
        if p.exists():
            raise res.ContractError("Duplicate shared run identity")
        project.atomic_write(p,project.json_bytes({"state":str(state),"name":name,"reservation":values}),None)
        fsync_dir(d)

def release(state,name,*,directory=None):
    d=ledger() if directory is None else directory
    validate_name(name)
    with FileLock(str(d/"lock"),timeout=5):
        p=d/(name+".json")
        if not p.exists():return
        try:
            r=json.loads(project.read_bytes(d,p.name,65536))
        except (ValueError, UnicodeError) :
            raise res.ContractError("Invalid shared reservation JSON") from None
        if not isinstance(r,dict) or r.get("state")!=str(state) or r.get("name")!=name:
            raise res.ContractError("Shared reservation owner mismatch")
        p.unlink()
        fsync_dir(d)
