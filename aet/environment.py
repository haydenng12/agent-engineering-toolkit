"""Manifest-driven offline environment plans; external digest approval required."""
import base64
from dataclasses import asdict
import json
import stat
from importlib.resources import files
from pathlib import PurePosixPath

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

def plan(root,grant,mode,topology="local",registry=None):
    from .environment_registry import load
    registry=load(registry,project.root_path(root))
    if topology not in ("local","sidecars"):raise res.ContractError("Unknown topology")
    root=project.root_path(root)
    if mode not in ("quick","full"):raise res.ContractError("Unknown environment mode")
    bundle=project.load(root)
    grant=sp.effective(sp.validate_grant(grant),bundle,Role.IMPLEMENTER)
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
    for s in ordered_services(env["services"],selected):
        if s["adapter"] in ("compose","supabase"):
            if topology!="sidecars" or s["config"] not in grant.files or s["image"] is not None or s["bindings"] or s["secret_refs"] or s["readiness"] is not None or s["lifecycle"]!="per-run":
                raise res.ContractError("Unsupported Compose group declaration")
            from .environment_compose import expand
            children=expand(project.read_bytes(root,s["config"],65536),s["id"],grant.image,registry)
            if s["adapter"]=="supabase":
                required={s["id"]+"-"+name for name in ("db","auth","rest","gateway")}
                if not required<={c["id"] for c in children} or any(c["adapter"]!="docker" for c in children):
                    raise res.ContractError("Supabase requires approved db/auth/rest/gateway image profiles")
            declared.extend(ordered_services(children,{c["id"] for c in children}))
        else:declared.append(s)
    if len({s["id"] for s in declared})!=len(declared):raise res.ContractError("Expanded service identity collision")
    for s in declared:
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
        p["lockfile_sha256"]=project.digest(project.read_bytes(root,path,sp.MAX_FILE))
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
    # No content leaves controller except the selected files via sandbox snapshot.
    source=[]
    total=0
    for path in sorted(grant.files):
        info=project.path_at(root,path).stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
            raise res.ContractError("Source must be a regular non-hardlinked file")
        raw=project.read_bytes(root,path,sp.MAX_FILE)
        total+=len(raw)
        if total>min(sp.MAX_SOURCE,grant.disk_mib*sp.MIB):
            raise res.ContractError("Environment source exceeds approved snapshot budget")
        source.append({"path":path,"sha256":project.digest(raw),"size":len(raw),
                       "mode":0o555 if info.st_mode&0o111 else 0o444})
    if len(services)>8 or len(steps)>64 or len(runtimes)>2:
        raise res.ContractError("Environment plan exceeds supported dimensions")
    if topology=="sidecars":
        from .environment_sidecars import allocation
        allocation(grant,services)
    result={"version":1,"topology":topology,"mode":mode,"manifest_sha256":digest(bundle),"grant_sha256":digest(asdict(grant)),
            "source":source,"snapshot_sha256":digest(source),"runtimes":runtimes,"services":services,"steps":steps,
            "seconds":grant.seconds,"image":grant.image,"runtime":grant.runtime}
    if len(project.json_bytes(result))>MAX_PLAN:
        raise res.ContractError("Environment plan too large")
    return {**result,"plan_sha256":digest(result),"authorized":False}

def run(root,state,grant,mode,approved_digest,topology="local",registry=None,*,diagnostic_sink=None):
    require_digest(approved_digest)
    spec=plan(root,grant,mode,topology,registry)
    if spec["plan_sha256"]!=approved_digest:
        raise res.ContractError("Environment plan changed or approval mismatch")
    # Encode bounded arguments rather than interpolating a shell command.
    runner=files("aet").joinpath("environment_mock_worker.py").read_text(encoding="utf-8")+"\n"+files("aet").joinpath("environment_worker.py").read_text(encoding="utf-8")
    def make_argv(descriptors):
        payload=base64.b64encode((runner+"\nmain("+repr(json.dumps({**spec,"sidecar_connections":descriptors},ensure_ascii=True))+")\n").encode()).decode()
        argv=["/usr/local/bin/python","-I","-S","-c",
              "import base64,sys;exec(compile(base64.b64decode(''.join(sys.argv[1:])), '<aet-environment>', 'exec'))"]
        argv.extend(payload[i:i+4000] for i in range(0,len(payload),4000))
        return argv
    extra={}
    if diagnostic_sink is not None:extra["diagnostic_sink"]=diagnostic_sink
    if topology=="sidecars" and any(s["adapter"]!="sqlite" for s in spec["services"]):
        extra.update(sidecars=spec["services"],argv_factory=make_argv)
    outcome=sandbox.execute(root,state,grant,Role.IMPLEMENTER,make_argv([]),expected_manifest=spec["manifest_sha256"],expected_grant=spec["grant_sha256"],expected_snapshot=spec["snapshot_sha256"],**extra)
    return {"plan_sha256":approved_digest,"workload":outcome,
            "clean":outcome["outcome"]=="completed" and outcome["cleanup_confirmed"],
            "authorized":False,"evidence":"candidate-owned checks; not protected verification"}
