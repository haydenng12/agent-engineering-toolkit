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

def validate_amounts(values, maximum):
    if (not isinstance(values, dict) or not values
            or any(not key for key in values)
            or (maximum is not None and set(values) != set(maximum))):
        raise res.ContractError("Invalid shared resource fields")
    if any(type(v) is not int or v <= 0 for v in values.values()):
        raise res.ContractError("Invalid shared resource amount")


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate reservation field")
    return result


def read_record(path, maximum):
    validate_name(path.stem)
    info = path.lstat()
    if path.suffix != ".json" or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise res.ContractError("Invalid shared reservation")
    try:
        raw = project.read_bytes(path.parent, path.name, 65536)
        record = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise res.ContractError("Invalid shared reservation JSON") from None
    if (not isinstance(record, dict) or set(record) != {"state", "name", "reservation"}
            or path.stem != record["name"] or not isinstance(record["state"], str)
            or not Path(record["state"]).is_absolute() or "\0" in record["state"]):
        raise res.ContractError("Invalid shared reservation")
    validate_amounts(record["reservation"], maximum)
    return record


def reserve(state, name, values, maximum, *, directory=None):
    validate_name(name)
    validate_amounts(values, maximum)
    if not Path(state).is_absolute():
        raise res.ContractError("Invalid shared reservation owner")
    d = ledger() if directory is None else directory
    with FileLock(str(d / "lock"), timeout=5):
        total = {k: 0 for k in maximum}
        for path in d.iterdir():
            # An interrupted atomic write can leave an unpublished temporary file.
            if path.name == "lock" or path.name.startswith(".aet-tmp-"):
                continue
            record = read_record(path, maximum)
            for key, value in record["reservation"].items():
                total[key] += value
        if any(total[k] + values[k] > maximum[k] for k in maximum):
            raise res.ContractError("Cross-state operator resource limit exceeded")
        path = d / (name + ".json")
        if path.exists():
            raise res.ContractError("Duplicate shared run identity")
        record = {"state": str(state), "name": name, "reservation": values}
        project.atomic_write(path, project.json_bytes(record), None)
        fsync_dir(d)


def release(state, name, *, directory=None):
    validate_name(name)
    d = ledger() if directory is None else directory
    from .sandbox import DEFAULT_LIMITS
    with FileLock(str(d / "lock"), timeout=5):
        path = d / (name + ".json")
        try:
            path.lstat()
        except FileNotFoundError:
            return
        record = read_record(path, DEFAULT_LIMITS if directory is None else None)
        if record["state"] != str(state):
            raise res.ContractError("Shared reservation owner mismatch")
        path.unlink()
        fsync_dir(d)
