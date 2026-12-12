"""Recoverable cooperative local edits. Not a hostile-writer security boundary."""
import base64
import json
import os

from contracts import res
from . import project, icm

JOURNAL = ".aet-transaction.json"
ALLOWED = {"README.md", ".engineering/discovery.json", *
           (f".engineering/{d}.yaml" for d in res.DOMAINS),*icm.PATHS}
LIMIT = 16 * 1024 * 1024


def encode(data):
    return None if data is None else base64.b64encode(data).decode("ascii")


def decode(data):
    return None if data is None else base64.b64decode(data, validate=True)


def current(root, name):
    p = project.path_at(root, name)
    return project.read_bytes(root, name) if p.exists() else None


def fsync_dir(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def journal_path(root):
    return project.path_at(root, JOURNAL)


def pending(root):
    return journal_path(root).exists()


def parse(root):
    try:
        record = json.loads(project.read_bytes(root,JOURNAL,LIMIT))
        if not isinstance(record,dict) or set(record) != {"version","created_directory","files"} or type(record["version"]) is not int or record["version"] != 1 or type(record["created_directory"]) is not bool:
            raise ValueError("bad journal")
        if not isinstance(record["files"],dict) or not record["files"] or not set(record["files"]) <= ALLOWED:
            raise ValueError("bad paths")
        entries={}
        for name, pair in record["files"].items():
            if not isinstance(pair,list) or len(pair)!=2:
                raise ValueError("bad file record")
            before, after = map(decode,pair)
            if (after is None and (before is None or name not in icm.LEGACY.values())) or (after is not None and len(after)>project.MAX_READ) or (before is not None and len(before)>project.MAX_READ):
                raise ValueError("bad file size")
            entries[name]=(before,after)
        validate_archives(entries)
        if record["created_directory"] and any(before is not None for name,(before,_) in entries.items() if name.startswith(".engineering/")):
            raise ValueError("bad directory rollback record")
        return record["created_directory"], entries
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise res.ContractError("Invalid recovery journal; inspect manually") from exc


def recover(root, *, apply=False):
    root=project.root_path(root)
    if not apply:
        return recover_locked(root,apply=False)
    with project.edit_lock(root):
        return recover_locked(root,apply=True)


def recover_locked(root, *, apply=False):
    if not pending(root):
        return {"pending":False,"applied":False}
    created, entries=parse(root)
    # Check every file before modifying any. Refuse to overwrite independent edits.
    for name,(old,new) in entries.items():
        if current(root,name) not in (old,new):
            raise res.ContractError(f"Recovery conflict: {name}; preserve journal and resolve manually")
    if created:
        folder=project.path_at(root,".engineering")
        if folder.exists() and not folder.is_dir():
            raise res.ContractError("Recovery conflict: engineering directory")
        if folder.exists() and any(f".engineering/{p.name}" not in entries for p in folder.iterdir()):
            raise res.ContractError("Recovery conflict: untracked files in newly created engineering directory")
    if apply:
        for name,(old,new) in reversed(list(entries.items())):
            actual=current(root,name)
            if actual==old:
                continue
            p=project.path_at(root,name)
            if old is None:
                p.unlink()
            else:
                project.atomic_write(p,old,actual)
            fsync_dir(p.parent)
        folder=root/".engineering"
        if created and folder.exists():
            folder.rmdir()
        journal_path(root).unlink()
        fsync_dir(root)
    return {"pending":not apply,"applied":apply,"files":sorted(entries)}


def commit_locked(root, entries, *, create_directory=False):
    """Caller holds the cooperative lock. Journal is durable before any target writes."""
    if pending(root):
        raise res.ContractError("Pending transaction; run aet recover")
    if not entries or not set(entries)<=ALLOWED:
        raise res.ContractError("Invalid transaction paths")
    validate_archives(entries)
    for name,(old,new) in entries.items():
        limit=res.MAX_BYTES if name.endswith(".yaml") else project.MAX_READ
        if current(root,name)!=old or (new is None and (old is None or name not in icm.LEGACY.values())) or (new is not None and len(new)>limit):
            raise res.ContractError("Transaction precondition failed")
    journal={"version":1,"created_directory":create_directory,
             "files":{name:[encode(old),encode(new)] for name,(old,new) in entries.items()}}
    raw=project.json_bytes(journal)
    if len(raw)>LIMIT:
        raise res.ContractError("Transaction journal exceeds size limit")
    project.atomic_write(journal_path(root),raw,None)
    fsync_dir(root)
    try:
        if create_directory:
            (root/".engineering").mkdir()
            fsync_dir(root)
        for name,(old,new) in entries.items():
            path=project.path_at(root,name)
            if new is None:
                if current(root,name)!=old:raise res.ContractError("Migration deletion precondition failed")
                path.unlink()
            else:project.atomic_write(path,new,old)
            fsync_dir(path.parent)
    except Exception:
        recover_locked(root,apply=True)
        raise
    journal_path(root).unlink()
    fsync_dir(root)


def validate_archives(entries):
    for domain,name in icm.LEGACY.items():
        if name in entries and entries[name][1] is None:
            if entries.get(icm.ARCHIVE[domain])!=(None,entries[name][0]) or icm.MARKER not in entries:
                raise res.ContractError("Legacy deletion requires exact archive and ICM marker")
