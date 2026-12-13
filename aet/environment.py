"""Manifest-driven offline environment plans; external digest approval required."""
from dataclasses import asdict
import stat

from contracts import res
from . import adapters, project, sandbox, sandbox_policy as sp
from .harness import Role
from .harness_contract import require_digest

SUPPORTED={"postgres":{"connection-url":"DATABASE_URL"},
           "redis":{"connection-url":"REDIS_URL"},
           "sqlite":{"database-path":"SQLITE_PATH"},
           "http-mock":{"base-url":"HTTP_MOCK_URL"}}
MANAGERS={"pip","npm","pnpm","yarn-classic","yarn-modern","uv","poetry"}
MAX_PLAN=96*1024

def confirmed(bundle,domain,field):
    r=bundle[domain][field]
    if r["status"]!="confirmed":
        raise res.ContractError("Unconfirmed environment input: "+domain+"."+field)
    return r["value"]

def ordered_services(services,selected):
    by_id={s["id"]:s for s in services}
    result=[]
    visited=set()
    visiting=set()
    def visit(key):
        if key in visited:return
        if key in visiting or key not in by_id:
            raise res.ContractError("Invalid service dependency graph")
        visiting.add(key)
        for dep in by_id[key]["depends_on"]:visit(dep)
        visiting.remove(key)
        visited.add(key)
        result.append(by_id[key])
    for key in sorted(selected):visit(key)
    return result

def digest(value):
    return "sha256:"+project.digest(project.json_bytes(value))

def plan(root,grant,mode,topology="local",registry=None,*,backend=None):
    from .environment_backend import DockerBackend
    from .environment_contract import lock
    backend=backend or DockerBackend()
    from .environment_registry import load
    registry=load(registry,project.root_path(root))
    if topology not in ("local","sidecars"):raise res.ContractError("Unknown topology")
    root=project.root_path(root)
    if mode not in ("quick","full"):raise res.ContractError("Unknown environment mode")
    bundle=project.load(root)
    grant=sp.effective(sp.validate_grant(grant),bundle,Role.IMPLEMENTER)
    # No content leaves controller except the selected files via sandbox snapshot.
    source=[]
    captured={}
    total=0
    for path in sorted(grant.files):
        info=project.path_at(root,path).stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            raise res.ContractError("Source must be a regular non-hardlinked file")
        raw=project.read_bytes(root,path,sp.MAX_FILE)
        captured[path]=raw
        total+=len(raw)
        if total>min(sp.MAX_SOURCE,grant.disk_mib*sp.MIB):
            raise res.ContractError("Environment source exceeds approved snapshot budget")
        source.append({"path":path,"sha256":project.digest(raw),"size":len(raw),
                       "mode":0o555 if info.st_mode&0o111 else 0o444})
    env={k:confirmed(bundle,"environment",k) for k in
         ("runtimes","services","setup","migrations","seed","secrets")}
    checks=[c for c in confirmed(bundle,"verification","checks") if mode in c["profiles"]]
    if not checks:raise res.ContractError("No checks selected")
    if env["secrets"]:raise res.ContractError("External secret injection is not supported")
    if any(c["path"]!="README.md" for c in project.drift(root)["changes"]):
        raise res.ContractError("Reconcile discovery drift before provisioning")
    selected={sid for c in checks for sid in c["service_ids"]}
    if mode=="full":selected.update(s["id"] for s in env["services"])
    allowed_env=set(confirmed(bundle,"policy","environment_allowlist"))
    services=[]
    bindings=set()
    declared=[]
    groups={}
    for s in ordered_services(env["services"],selected):
        if s["adapter"] in ("compose","supabase"):
            if topology!="sidecars" or s["config"] not in grant.files or s["image"] is not None or s["bindings"] or s["secret_refs"] or s["readiness"] is not None or s["lifecycle"]!="per-run":
                raise res.ContractError("Unsupported Compose group declaration")
            from .environment_compose import expand
            children=expand(captured[s["config"]],s["id"],grant.image,registry)
            if s["adapter"]=="supabase":
                required={s["id"]+"-"+name for name in ("db","auth","rest","gateway")}
                if not required<={c["id"] for c in children} or any(c["adapter"]!="docker" for c in children):
                    raise res.ContractError("Supabase requires approved db/auth/rest/gateway image profiles")
            groups[s["id"]]=[c["id"] for c in children]
            for child in children:
                child["depends_on"]+=s["depends_on"]
            declared.extend(children)
        else:declared.append(dict(s))
    for child in declared:
        child["depends_on"]=sorted({member for dep in child["depends_on"] for member in groups.get(dep,[dep])})
    if len({s["id"] for s in declared})!=len(declared):raise res.ContractError("Expanded service identity collision")
    for s in ordered_services(declared,{s["id"] for s in declared}):
        kind=s["adapter"]
        profile=registry.get(s["image"]) if kind=="docker" and topology=="sidecars" else None
        if (kind not in SUPPORTED and profile is None) or s["lifecycle"]!="per-run" or (profile is None and s["image"] not in (None,grant.image)) or s["secret_refs"] or (s["config"] is not None and not (kind=="http-mock")):
            raise res.ContractError("Unsupported offline service declaration: "+s["id"])
        # Built-in readiness is mandatory; optional project readiness is additional.
        for b in s["bindings"]:
            key=b["environment_variable"]
            expected=profile["bindings"].get(b["output"],{}).get("variable") if profile else SUPPORTED[kind].get(b["output"])
            if expected!=key or key not in allowed_env or key in bindings:
                raise res.ContractError("Unsupported, duplicate or unapproved service binding: "+key)
            bindings.add(key)
        s=dict(s)
        if profile is not None:s["profile"]=profile
        if s["config"] is not None:
            if s["config"] not in grant.files:raise res.ContractError("Mock configuration outside approved source")
            from .environment_mock import routes
            s["routes"]=routes(project.read_bytes(root,s["config"],65536))
        services.append(s)
    runtimes=[]
    kinds=set()
    for runtime in env["runtimes"]:
        p=adapters.resolve(runtime)
        if p["manager"] not in MANAGERS or p["runtime"] in kinds:
            raise res.ContractError("Offline installer unsupported or ambiguous runtime: "+runtime["id"])
        kinds.add(p["runtime"])
        path=p["lockfile"]
        if path not in grant.files:
            raise res.ContractError("Lockfile not in approved snapshot")
        if p["manager"]!="pip" and not any(path.startswith(w+"/") for w in grant.writable):
            raise res.ContractError("Installer requires approved writable package directory")
        p["lockfile_sha256"]=project.digest(captured[path])
        runtimes.append(p)
    def cmd(c):
        res.portable_path(c["cwd"])
        if c["cwd"]!="." and not any(p.startswith(c["cwd"]+"/") for p in grant.files):
            raise res.ContractError("Command cwd outside approved snapshot")
        sandbox.command(c["argv"])
        if c["timeout_seconds"]>grant.seconds:
            raise res.ContractError("Command deadline exceeds effective workload limit")
        return c
    steps=[]
    for c in env["setup"]:steps.append({"stage":"setup","command":cmd(c)})
    if mode=="full" or services:
        for kind in ("migrations","seed"):
            for c in env[kind]:steps.append({"stage":kind,"command":cmd(c)})
    for c in checks:steps.append({"stage":"check","id":c["id"],"command":cmd(c["command"])})
    for s in services:
        if s["readiness"] is not None:cmd(s["readiness"])
    if len(services)>8 or len(steps)>64 or len(runtimes)>2:
        raise res.ContractError("Environment plan exceeds supported dimensions")
    result={"version":1,"topology":topology,"mode":mode,"manifest_sha256":digest(bundle),"grant_sha256":digest(asdict(grant)),
            "source":source,"snapshot_sha256":digest(source),"runtimes":runtimes,"services":services,"steps":steps,
            "seconds":grant.seconds,"image":grant.image,"runtime":grant.runtime}
    result["environment_lock"]=lock(result,grant,backend.capabilities())
    backend.validate(result,grant)
    if len(project.json_bytes(result))>MAX_PLAN:
        raise res.ContractError("Environment plan too large")
    return {**result,"plan_sha256":digest(result),"authorized":False}

def run(root,state,grant,mode,approved_digest,topology="local",registry=None,*,diagnostic_sink=None,backend=None,stream_sink=None,run_deadline=None,expected_runtime_sha256=None):
    from .environment_backend import DockerBackend
    from .environment_contract import observation
    require_digest(approved_digest)
    backend=backend or DockerBackend()
    spec=plan(root,grant,mode,topology,registry,backend=backend)
    if spec["plan_sha256"]!=approved_digest:
        raise res.ContractError("Environment plan changed or approval mismatch")
    options = {}
    if stream_sink is not None:
        options["stream_sink"] = stream_sink
    if run_deadline is not None:
        options["run_deadline"] = run_deadline
    if expected_runtime_sha256 is not None:
        options["expected_runtime_sha256"] = expected_runtime_sha256
    outcome=backend.execute(root,state,grant,spec,diagnostic_sink,**options)
    return observation(spec,outcome)
