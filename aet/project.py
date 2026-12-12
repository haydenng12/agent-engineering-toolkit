"""Bounded onboarding, documentation synchronization and drift detection.

Writes are for a maintainer-controlled checkout, not a hostile concurrent writer.
No commands in project configuration are executed.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from filelock import FileLock, Timeout
import tomli

from contracts import res
from contracts.res import ContractError

MAX_READ = 2 * 1024 * 1024
MARKERS = ("package.json", "package-lock.json", "npm-shrinkwrap.json",
           "pnpm-lock.yaml", "yarn.lock", ".nvmrc", ".node-version",
           "pyproject.toml", "requirements.txt", "requirements.lock", "uv.lock",
           "poetry.lock", ".python-version", "compose.yaml", "docker-compose.yml",
           "Dockerfile", "engineering.json")
BASE = ".engineering"


def root_path(root):
    p = Path(root).resolve(strict=True)
    if not p.is_dir():
        raise ContractError("Project root must be a directory")
    return p


def path_at(root, relative):
    res.portable_path(relative)
    target = root / relative
    # Reject symlinks/junctions along existing segments. No runtime containment
    # guarantee against concurrent hostile mutations; Phase 1C supplies isolation.
    for part in [target, *target.parents]:
        if part == root:
            break
        if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
            raise ContractError("Symlink/junction in managed path")
    if not target.resolve().is_relative_to(root):
        raise ContractError("Managed path escapes root")
    return target


def read_bytes(root, relative, maximum=MAX_READ):
    p = path_at(root, relative)
    if not p.is_file():
        raise ContractError(f"Missing regular file: {relative}")
    with p.open("rb") as f:
        data = f.read(maximum + 1)
    if len(data) > maximum:
        raise ContractError(f"File exceeds read budget: {relative}")
    return data


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def empty_bundle():
    return {d: {"schema_version": 1, **{
        key: {"status": "unknown", "value": None, "source": None,
              "reason": "Needs maintainer confirmation"}
        for key in res.SCHEMA["$defs"][d]["properties"] if key != "schema_version"}}
        for d in res.DOMAINS}


def proposed(value, source):
    return {"status": "inferred", "value": value, "source": source,
            "reason": "Review and confirm before planning execution"}


def discover(root, locations=(".",)):
    """Read only named configuration files in explicit locations; never walk."""
    root = root_path(root)
    if len(locations) > 32:
        raise ContractError("Discovery supports at most 32 explicit locations")
    bundle = empty_bundle()
    facts = {}
    hints = []
    runtimes = []
    checks = []
    for location in sorted(set(locations)):
        folder = path_at(root, location)
        if not folder.is_dir():
            raise ContractError("Discovery location is not a directory")
        prefix = "" if location == "." else location + "/"
        for name in MARKERS:
            relative = prefix + name
            target = path_at(root, relative)
            if target.is_file():
                facts[relative] = digest(read_bytes(root, relative))
        if prefix + "package.json" in facts:
            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ContractError("Duplicate package.json key")
                    result[key] = value
                return result
            try:
                pkg = json.loads(read_bytes(root, prefix + "package.json", res.MAX_BYTES), object_pairs_hook=unique_pairs)
            except (ValueError, RecursionError) as exc:
                raise ContractError("Invalid package.json") from exc
            if not isinstance(pkg, dict):
                raise ContractError("package.json must be an object")
            scripts = pkg.get("scripts", {})
            if not isinstance(scripts, dict):
                raise ContractError("package.json scripts must be an object")
            hints.append({"location": location, "kind": "node",
                          "name": pkg.get("name") if isinstance(pkg.get("name"), str) else None,
                          "package_manager": pkg.get("packageManager") if isinstance(pkg.get("packageManager"), str) else None,
                          "script_names": sorted(scripts),
                          "lockfiles": [n for n in ("package-lock.json","npm-shrinkwrap.json","pnpm-lock.yaml","yarn.lock")
                                        if prefix+n in facts]})
            hint = hints[-1]
            manager = hint["package_manager"]
            version_files = [prefix+n for n in (".node-version",".nvmrc") if prefix+n in facts]
            versions = {read_bytes(root,n,256).decode("utf-8").strip().removeprefix("v") for n in version_files}
            if manager and re.fullmatch(r"(npm|pnpm|yarn)@[0-9]+\.[0-9]+\.[0-9]+",manager) and len(versions)==1 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",next(iter(versions))):
                name, mv = manager.split("@")
                accepted = {"npm":{"package-lock.json","npm-shrinkwrap.json"},"pnpm":{"pnpm-lock.yaml"},"yarn":{"yarn.lock"}}[name]
                if len(hint["lockfiles"]) == 1 and hint["lockfiles"][0] in accepted:
                    rid = f"node-{len(runtimes)+1}"
                    runtimes.append({"id":rid,"kind":"node","version":next(iter(versions)),
                                     "package_manager":{"name":name,"version":mv,"lockfile":prefix+hint["lockfiles"][0]}})
                    for script in ("lint","typecheck","test:unit","test:integration","test:e2e","build"):
                        if script in scripts:
                            quick = script in ("lint","typecheck","test:unit")
                            kind = {"lint":"lint","typecheck":"type","test:unit":"unit","test:integration":"integration","test:e2e":"e2e"}.get(script,"other")
                            checks.append({"id":f"check-{len(checks)+1}","name":script,
                                           "component":None,"command":{"argv":[name,"run",script],"cwd":location,"timeout_seconds":300},
                                           "kind":kind,"profiles":["quick","full"] if quick else ["full"],
                                           "runtime_ids":[rid],"service_ids":[]})
        if any(prefix+n in facts for n in ("pyproject.toml","requirements.txt","requirements.lock","uv.lock","poetry.lock")):
            py_locks=[n for n in ("requirements.lock","requirements.txt","uv.lock","poetry.lock") if prefix+n in facts]
            settings={}
            if prefix+"pyproject.toml" in facts:
                try:
                    settings=tomli.loads(read_bytes(root,prefix+"pyproject.toml",res.MAX_BYTES).decode("utf-8"))
                except (ValueError,UnicodeError) as exc:
                    raise ContractError("Invalid pyproject.toml") from exc
            tools=settings.get("tool",{})
            if not isinstance(tools,dict):
                raise ContractError("Invalid Python tool configuration")
            declarations=[]
            for tool,field in (("uv","required-version"),("poetry","requires-poetry")):
                candidate=tools.get(tool,{})
                if isinstance(candidate,dict) and isinstance(candidate.get(field),str):
                    v=candidate[field].removeprefix("==")
                    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",v):
                        declarations.append((tool,v))
            aet=tools.get("aet",{})
            explicit=aet.get("package-manager") if isinstance(aet,dict) else None
            if isinstance(explicit,str) and re.fullmatch(r"(pip|uv|poetry)@[0-9]+\.[0-9]+\.[0-9]+",explicit):
                declarations.append(tuple(explicit.split("@")))
            version=read_bytes(root,prefix+".python-version",256).decode().strip() if prefix+".python-version" in facts else ""
            hints.append({"location":location,"kind":"python","lockfiles":py_locks,
                          "runtime_version":version or None,"manager_candidates":[list(d) for d in sorted(set(declarations))]})
            if len(set(declarations))==1 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version):
                name,mv=declarations[0]
                accepted={"pip":{"requirements.lock","requirements.txt"},"uv":{"uv.lock"},"poetry":{"poetry.lock"}}[name]
                matching=[n for n in py_locks if n in accepted]
                if len(matching)==1:
                    rid=f"python-{len(runtimes)+1}"
                    runtimes.append({"id":rid,"kind":"python","version":version,
                                     "package_manager":{"name":name,"version":mv,"lockfile":prefix+matching[0]}})
                    for tool,kind,tail in (("pytest","unit",[]),("ruff","lint",["check","."]),("mypy","type",["."])):
                        if tool not in tools:
                            continue
                        invocation=(["python","-m",tool] if name=="pip" else [name,"run",tool])+tail
                        checks.append({"id":f"check-{len(checks)+1}","name":tool,"component":None,
                                       "command":{"argv":invocation,"cwd":location,"timeout_seconds":300},
                                       "kind":kind,"profiles":["quick","full"],"runtime_ids":[rid],"service_ids":[]})
        if any(prefix+n in facts for n in ("compose.yaml","docker-compose.yml","Dockerfile")):
            hints.append({"location": location,"kind":"service-config","review_required":True})
    if "engineering.json" in facts:
        migration = res.migrate_legacy(read_bytes(root, "engineering.json", res.MAX_BYTES))
        bundle = migration["bundle"]
    else:
        migration = None
        if runtimes:
            bundle["environment"]["runtimes"] = proposed(runtimes, "Explicit runtime and manager version declarations with matching lockfiles in discovery sources")
        if checks:
            bundle["verification"]["checks"] = proposed(checks, "Named package scripts or Python tool configuration; prerequisites and service dependencies unconfirmed")
    res.validate(bundle)
    return {"bundle": bundle, "sources": facts, "hints": hints,
            "locations": sorted(set(locations)), "legacy": migration,
            "authorized": False}


def load(root):
    root = root_path(root)
    from . import transactions
    if transactions.pending(root):
        raise ContractError("Pending transaction; run aet recover")
    from . import icm
    if icm.active(root):return icm.load(root)
    for d in res.DOMAINS:
        path_at(root, f"{BASE}/{d}.yaml")
    return res.load_bundle(root)


def atomic_write(path, data, expected=None):
    """Replace one file atomically, after checking prior contents under our lock."""
    exists = path.exists()
    if exists and not path.is_file():
        raise ContractError("Managed destination is not a regular file")
    if exists != (expected is not None) or (exists and path.read_bytes() != expected):
        raise ContractError("Managed file changed since planning")
    fd, tmp = tempfile.mkstemp(prefix=".aet-tmp-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if exists:
            os.chmod(tmp, stat.S_IMODE(path.stat().st_mode))
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@contextmanager
def edit_lock(root):
    lock = path_at(root, ".aet-edit.lock")
    try:
        with FileLock(str(lock), timeout=0):
            yield
    except Timeout as exc:
        raise ContractError("Another managed edit is active") from exc


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)+"\n").encode()


def readme_bytes(root):
    path = path_at(root, "README.md")
    return read_bytes(root, "README.md") if path.exists() else None


def merged_readme(old, bundle, layout="res"):
    if layout=="icm":
        from . import icm
        return icm.readme(old,bundle)
    return res.merge_readme((old or b"").decode("utf-8"), bundle).encode("utf-8")


def layout(root):
    from . import icm
    return "icm" if icm.active(root) else "res"


def domain_edit(root,domain,value):
    from . import icm
    if layout(root)=="icm":
        name=icm.DOMAINS[domain]
        raw=read_bytes(root,name)
        return name,(raw,icm.replace(raw,value))
    name=f"{BASE}/{domain}.yaml"
    return name,(read_bytes(root,name,res.MAX_BYTES),json_bytes(value))


def initialize(root, proposal, *, apply=False, layout="res"):
    from . import icm
    if layout not in ("res","icm"):raise ContractError("Unsupported workspace layout")
    root = root_path(root)
    bundle = proposal["bundle"]
    res.validate(bundle)
    from . import transactions
    if transactions.pending(root):
        raise ContractError("Pending transaction; run aet recover")
    dest = path_at(root, BASE)
    if dest.exists():
        raise ContractError("Engineering directory already exists; use validate/docs sync")
    old = readme_bytes(root)
    new = merged_readme(old, bundle,layout)
    declarations=icm.entries(bundle) if layout=="icm" else {f"{BASE}/{d}.yaml":json_bytes(bundle[d]) for d in res.DOMAINS}
    output = {"created": list(declarations) +
              [f"{BASE}/discovery.json"], "readme_changed": new != old, "applied": False}
    if not apply:
        return output
    with edit_lock(root):
        if transactions.pending(root) or dest.exists() or readme_bytes(root) != old:
            raise ContractError("Repository changed or recovery pending")
        if proposal["locations"] and discover(root, proposal["locations"])["sources"] != proposal["sources"]:
            raise ContractError("Discovery sources changed since planning")
        entries={name:(None,data) for name,data in declarations.items()}
        baseline={k:proposal[k] for k in ("sources","locations")}
        entries[f"{BASE}/discovery.json"]=(None,json_bytes(baseline))
        entries["README.md"]=(old,new)
        transactions.commit_locked(root,entries,create_directory=True)
        output["applied"]=True
    return output


def sync_docs(root, *, apply=False):
    root = root_path(root)
    bundle = load(root)
    old = readme_bytes(root)
    new = merged_readme(old, bundle,layout(root))
    changed = new != old
    if changed and apply:
        with edit_lock(root):
            if load(root) != bundle:
                raise ContractError("Manifest changed since planning")
            from . import transactions
            transactions.commit_locked(root,{"README.md":(old,new)})
    return {"changed": changed, "applied": bool(changed and apply)}


def drift(root):
    root = root_path(root)
    bundle = load(root)
    baseline = path_at(root, BASE+"/discovery.json")
    changes = []
    if baseline.is_file():
        record = res.parse_yaml(read_bytes(root, BASE+"/discovery.json"))
        if not isinstance(record, dict) or not {"sources","locations"} <= set(record) or set(record) - {"sources","locations","acknowledgement"} or not isinstance(record["sources"],dict) or not isinstance(record["locations"],list):
            raise ContractError("Invalid discovery baseline")
        if len(record["locations"]) > 32 or not all(isinstance(p,str) for p in record["locations"]):
            raise ContractError("Invalid baseline locations")
        allowed = {("" if p=="." else p+"/")+m for p in record["locations"] for m in MARKERS}
        if not set(record["sources"]) <= allowed or not all(isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v) for v in record["sources"].values()):
            raise ContractError("Invalid baseline source path or digest")
        for name in sorted(allowed):
            p = path_at(root,name)
            actual = digest(read_bytes(root,name)) if p.is_file() else None
            if actual != record["sources"].get(name):
                changes.append({"path":name,"status":"changed" if actual and name in record["sources"] else ("added" if actual else "missing")})
    else:
        changes.append({"path":BASE+"/discovery.json","status":"baseline_missing"})
    if sync_docs(root)["changed"]:
        changes.append({"path":"README.md","status":"generated_section_drift"})
    return {"changes":changes,"clean":not changes,"authorized":False}


def acknowledge_drift(root, reason, *, apply=False, locations=None):
    """Record explicitly reviewed source changes; does not change manifest status."""
    if not isinstance(reason,str) or not reason.strip() or len(reason)>500:
        raise ContractError("A nonempty review reason of at most 500 characters is required")
    root=root_path(root)
    bundle=load(root)
    status=drift(root)
    baseline=path_at(root,BASE+"/discovery.json")
    if not baseline.is_file():
        raise ContractError("Missing discovery baseline; recover it explicitly")
    original=read_bytes(root,BASE+"/discovery.json")
    old=res.parse_yaml(original)
    locations=sorted(set(old["locations"] + (locations or [])))
    if len(locations)>32 or any(not path_at(root,p).is_dir() for p in locations):
        raise ContractError("Invalid explicit tracking locations")
    # No re-discovery or inference: rehash only the declared marker set.
    sources={}
    for location in locations:
        for marker in MARKERS:
            name=("" if location=="." else location+"/")+marker
            if path_at(root,name).is_file():
                sources[name]=digest(read_bytes(root,name))
    updated={"locations":locations,"sources":sources,"acknowledgement":{
        "reason":reason,"manifest_sha256":digest(json_bytes(bundle)),
        "previous_baseline_sha256":digest(original)}}
    if apply:
        with edit_lock(root):
            if load(root)!=bundle or drift(root)!=status:
                raise ContractError("Repository changed since acknowledgement preview")
            # Check actual hashes, not just the list of changed filenames.
            for location in locations:
                for marker in MARKERS:
                    name=("" if location=="." else location+"/")+marker
                    p=path_at(root,name)
                    current=digest(read_bytes(root,name)) if p.is_file() else None
                    if current!=sources.get(name):
                        raise ContractError("Source changed during acknowledgement")
            from . import transactions
            transactions.commit_locked(root,{BASE+"/discovery.json":(original,json_bytes(updated))})
    return {"applied":apply,"changes":status["changes"],"authorized":False,
            "warning":"Source baseline only; manifest declarations and permissions unchanged"}


def set_field(root, domain, field, value, status, source, reason, *, apply=False):
    """Explicitly edit one typed record; no authority is established."""
    root=root_path(root)
    bundle=load(root)
    original=json_bytes(bundle)
    if domain not in res.DOMAINS or field not in bundle[domain] or field=="schema_version":
        raise ContractError("Unknown domain field")
    bundle[domain][field]={"status":status,"value":value,"source":source,"reason":reason}
    res.validate(bundle)
    name,entry=domain_edit(root,domain,bundle[domain])
    if apply:
        with edit_lock(root):
            # Validate the entire current bundle again; compare target bytes.
            current=load(root)
            if json_bytes(current)!=original:
                raise ContractError("Another manifest changed since planning")
            from . import transactions
            transactions.commit_locked(root,{name:entry})
    return {"domain":domain,"field":field,"status":status,"applied":apply,
            "readme_sync_required":True,"authorized":False}
