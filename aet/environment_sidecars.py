"""Trusted, restricted same-image service containers.

All containers share only a network-none namespace. No daemon socket, host
mount, host ports, external network, or candidate-supplied entrypoint.
"""
from dataclasses import replace
import json
import re
import secrets
import time
from importlib.resources import files
from contracts import res

KINDS={"postgres","redis","http-mock"}

def allocation(grant,services):
    count=sum(s["adapter"] in KINDS for s in services)
    if not count:return grant,[]
    if grant.runtime!="runc":
        raise res.ContractError("Multi-container network namespace currently requires runc")
    # Fixed per-service ceilings are reserved from the original grant, not added.
    limits={"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":48}
    main=replace(grant,**{k:getattr(grant,k)-count*v for k,v in limits.items()})
    if main.memory_mib<64 or main.cpu_millicores<100 or main.pids<8 or main.disk_mib<len(main.writable)+8:
        raise res.ContractError("Insufficient resources for isolated services")
    return main,[replace(grant,writable=(),**limits) for _ in range(count)]

def descriptors(services):
    result=[]
    for index,s in enumerate(services):
        if s["adapter"] in KINDS:
            result.append({"id":s["id"],"kind":s["adapter"],"port":16000+index,
                           "password":secrets.token_hex(24),"routes":s.get("routes",[])})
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

def start(backend,run,grant,services,remaining,watchdog):
    from . import sandbox as sb
    main,grants=allocation(grant,services)
    desc=descriptors(services)
    source=files("aet").joinpath("environment_service_worker.py").read_text(encoding="utf-8")
    network="none"
    for name,g,s in zip(names(run,desc),grants,desc):
        if watchdog.proc.poll() is not None:raise res.ContractError("Service watchdog unavailable")
        # create_args shares existing hardening flags and inspector.
        argv=[sb.ENTRY,"-I","-S","-c",source+"\nmain()\n",json.dumps(s)]
        args=sb.create_args(name,g,None,argv,network=network)
        backend.require(args,timeout=min(15,remaining()))
        info=backend.inspect(name,timeout=min(10,remaining()))
        sb.assert_config(info,g,None,network=network)
        backend.require(["start",name],timeout=min(10,remaining()))
        if not backend.inspect(name,timeout=min(10,remaining()))["State"]["Running"]:
            raise res.ContractError("Service container exited before readiness")
        if network=="none":
            ident=info["Id"]
            if not re.fullmatch(r"[a-f0-9]{64}",ident):raise res.ContractError("Invalid service container identity")
            network="container:"+ident
    return main,network,desc
