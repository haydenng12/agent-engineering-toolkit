"""Trusted, restricted same-image service containers.

All containers share only a network-none namespace. No daemon socket, host
mount, host ports, external network, or candidate-supplied entrypoint.
"""
from dataclasses import replace
import json
import base64
import re
import secrets
import time
import threading
from importlib.resources import files
from contracts import res

KINDS={"postgres","redis","http-mock","docker"}

def allocation(grant,services):
    count=sum(s["adapter"] in KINDS for s in services)
    if not count:return grant,[]
    if grant.runtime!="runc":
        raise res.ContractError("Multi-container network namespace currently requires runc")
    # Fixed per-service ceilings are reserved from the original grant, not added.
    limits={"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":96}
    children=[s for s in services if s["adapter"] in KINDS]
    allocations=[s["profile"]["resources"] if s["adapter"]=="docker" else limits for s in children]
    main=replace(grant,**{k:getattr(grant,k)-sum(a[k] for a in allocations) for k in limits})
    if main.memory_mib<64 or main.cpu_millicores<100 or main.pids<8 or main.disk_mib<len(main.writable)+8:
        raise res.ContractError("Insufficient resources for isolated services")
    return main,[replace(grant,writable=(),image=s.get("image") or grant.image,**a) for s,a in zip(children,allocations)]

def ports(services):
    result={}
    for index,s in enumerate(services):
        if s["adapter"] in KINDS:
            port=s["profile"]["port"] if s["adapter"]=="docker" else 16000+index
            if port in result.values():raise res.ContractError("Service port collision")
            result[s["id"]]=port
    return result

def descriptors(services):
    result=[]
    assigned=ports(services)
    run_secret=secrets.token_hex(32)
    for s in services:
        if s["adapter"] in KINDS:
            port=assigned[s["id"]]
            desc={"id":s["id"],"kind":s["adapter"],"port":port,
                  "password":secrets.token_hex(24),"routes":s.get("routes",[])}
            if s["adapter"]=="docker":
                desc["profile"]=s["profile"]
                desc["run_secret"]=run_secret
                from .environment_registry import render
                desc["bindings"]={k:render(v["value"],port,desc["password"],run_secret) for k,v in s["profile"]["bindings"].items()}
            result.append(desc)
    return result

def names(run,services):
    return [run+"-svc-"+str(i) for i in range(len(services))]

def group_cleanup(backend,run,state,seconds):
    """Clean known group in reverse order. The journal is controller-owned."""
    deadline=time.monotonic()+seconds
    journal=state/run/"run.json"
    record=json.loads(journal.read_bytes())
    children=record.get("sidecars",[])
    if not isinstance(children,list) or len(children)>8 or children!=names(run,children):
        raise res.ContractError("Invalid service cleanup journal")
    clean=True
    for name in [run,*reversed(children)]:
        remaining=deadline-time.monotonic()
        if remaining<=0:return False
        clean=backend.cleanup(name,remaining) and clean
    return clean

def start(backend,run,grant,services,remaining,watchdog,diagnostic_sink=None,attached=None):
    from . import sandbox as sb
    main,grants=allocation(grant,services)
    desc=descriptors(services)
    source=files("aet").joinpath("environment_mock_worker.py").read_text(encoding="utf-8")+"\n"+files("aet").joinpath("environment_service_worker.py").read_text(encoding="utf-8")
    network="none"
    for name,g,s in zip(names(run,desc),grants,desc):
        if watchdog.proc.poll() is not None:raise res.ContractError("Service watchdog unavailable")
        # create_args shares existing hardening flags and inspector.
        entry=sb.ENTRY
        environment={}
        if s["kind"]=="docker":
            from .environment_registry import render
            backend.info(g,timeout=min(15,remaining()))
            argv=[render(a,s["port"],s["password"],s["run_secret"]) for a in s["profile"]["argv"]]
            entry=argv[0]
            environment={k:render(v,s["port"],s["password"],s["run_secret"]) for k,v in s["profile"].get("environment",{}).items()}
        else:
            payload=base64.b64encode((source+"\nmain(json.loads("+repr(json.dumps(s,ensure_ascii=True))+"))\n").encode()).decode()
            argv=[sb.ENTRY,"-I","-S","-c","import base64,sys;exec(compile(base64.b64decode(''.join(sys.argv[1:])), '<service>', 'exec'))",
                  *[payload[i:i+4000] for i in range(0,len(payload),4000)]]
        args=sb.create_args(name,g,None,argv,network=network,entrypoint=entry,environment=environment)
        backend.require(args,timeout=min(15,remaining()))
        info=backend.inspect(name,timeout=min(10,remaining()))
        sb.assert_config(info,g,None,network=network,entrypoint=entry,environment=environment)
        if diagnostic_sink is None:
            backend.require(["start",name],timeout=min(10,remaining()))
            if not backend.inspect(name,timeout=min(10,remaining()))["State"]["Running"]:
                raise res.ContractError("Service container exited before readiness: "+s["id"])
        else:
            # Trusted synthetic qualification only. Same container security settings,
            # bounded live stream, no Docker log files or persisted raw diagnostics.
            proc=backend.start(name)
            def read(p=proc,label=s["id"]):
                sb.drain(p,time.monotonic()+grant.seconds,grant.log_mib*1024*1024,lambda:False,
                         diagnostic=lambda data:diagnostic_sink(label,data))
            thread=threading.Thread(target=read,daemon=True)
            attached.append((proc,thread));thread.start()
            until=time.monotonic()+min(10,remaining())
            while not backend.inspect(name,timeout=min(10,remaining()))["State"]["Running"]:
                if proc.poll() is not None or time.monotonic()>=until:
                    thread.join(timeout=1)
                    raise res.ContractError("Service container exited before readiness: "+s["id"])
                time.sleep(.05)

        s["observed_image"]=g.image
        s["observed_runtime"]=g.runtime
        s["readiness_level"]="process-started"
        if s["kind"]=="docker" and s["profile"]["probe"]["kind"]=="exec":
            functional_ready(backend,name,s,remaining,watchdog)
            s["readiness_level"]="trusted-functional-probe"
        if network=="none":
            ident=info["Id"]
            if not re.fullmatch(r"[a-f0-9]{64}",ident):raise res.ContractError("Invalid service container identity")
            network="container:"+ident
    return main,network,desc

def functional_ready(backend,name,service,remaining,watchdog):
    """Trusted probe runs inside its existing nonroot container, never host."""
    from .environment_registry import render
    args=[render(a,service["port"],service["password"],service["run_secret"]) for a in service["profile"]["probe"]["argv"]]
    deadline=time.monotonic()+min(30,remaining())
    while time.monotonic()<deadline:
        if watchdog.proc.poll() is not None or not backend.inspect(name,timeout=min(2,remaining()))["State"]["Running"]:
            raise res.ContractError("Service stopped before functional readiness")
        # Do not retry a timed-out exec: its process might survive until group teardown.
        if backend.probe(name,args,timeout=min(5,remaining())):return
        time.sleep(.15)
    raise res.ContractError("Service functional readiness deadline exceeded")
