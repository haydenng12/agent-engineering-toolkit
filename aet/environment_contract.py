"""Versioned environment identity and capability negotiation.

No backend or service grants are imported from a candidate. Phase 1E can
consume the lock and observations, not trust a candidate's successful exit.
"""
from dataclasses import asdict, dataclass
from importlib.resources import files
from typing import Protocol
import json
from contracts import res
from . import project

VERSION=1
CODE=("environment.py","environment_contract.py","environment_backend.py",
      "environment_worker.py","environment_service_worker.py","environment_mock_worker.py",
      "environment_sidecars.py","environment_registry.py","environment_compose.py","environment_mock.py",
      "sandbox.py","sandbox_policy.py","sandbox_watchdog.py","sandbox_host.py","service_broker.py","adapters.py",
      "compatibility.json","project.py","transactions.py","icm.py")

def digest(value):
    return "sha256:"+project.digest(project.json_bytes(value))

@dataclass(frozen=True)
class Capabilities:
    backend:str
    runtimes:tuple
    topologies:tuple
    network_modes:tuple=("offline",)
    storage_modes:tuple=("ephemeral",)
    functional_probe:bool=True
    # Backend-specific runtime/topology pairs, rather than assuming Cartesian product.
    unsupported_pairs:tuple=()

class Backend(Protocol):
    def capabilities(self)->Capabilities:...
    def validate(self,spec,grant)->None:...
    def execute(self,root,state,grant,spec,diagnostic_sink=None,*,stream_sink=None,run_deadline=None,expected_runtime_sha256=None)->dict:...

def requirements(spec):
    return {"runtime":spec["runtime"],"topology":spec["topology"],
            "network":"offline","storage":"ephemeral","functional_probe":True}

def negotiate(spec,caps):
    r=requirements(spec)
    if (r["runtime"] not in caps.runtimes or r["topology"] not in caps.topologies
            or r["network"] not in caps.network_modes or r["storage"] not in caps.storage_modes
            or not caps.functional_probe):
        raise res.ContractError("Environment backend lacks required capabilities")
    # The current runsc backend does not support shared network sidecars.
    if (r["runtime"],r["topology"]) in caps.unsupported_pairs:
        raise res.ContractError("Requested runtime/topology pair is not qualified")
    return {"backend":caps.backend,"requirements":r,"authorized":False}

def lock(spec,grant,caps):
    negotiated=negotiate(spec,caps)
    images=[{"service":"workload","image":spec["image"],"provenance":"operator-approved local image ID"}]
    for service in spec["services"]:
        images.append({"service":service["id"],"image":service.get("image") or spec["image"],
                       "provenance":"operator-approved local image ID"})
    # Hash executable controller/worker implementation as well as selected data.
    code={name:"sha256:"+project.digest(files("aet").joinpath(name).read_bytes()) for name in CODE}
    result={"version":VERSION,"requirements":negotiated["requirements"],"backend":caps.backend,
            "manifest_sha256":spec["manifest_sha256"],"grant_sha256":spec["grant_sha256"],
            "snapshot_sha256":spec["snapshot_sha256"],"images":images,
            "runtime_inputs":spec["runtimes"],"services_sha256":digest(spec["services"]),
            "commands_sha256":digest(spec["steps"]),"resources":asdict(grant),
            "implementation":code,"provenance":{"image_publisher":"unverified",
                "dependency_origin":"bound to approved image and lockfiles; not independently attested",
                "verification":"candidate-owned"}}
    return {**result,"lock_sha256":digest(result)}

def validate_lock(value):
    expected={"version","requirements","backend","manifest_sha256","grant_sha256","snapshot_sha256","images","runtime_inputs","services_sha256","commands_sha256","resources","implementation","provenance","lock_sha256"}
    if not isinstance(value,dict) or set(value)!=expected or type(value.get("version")) is not int or value.get("version")!=VERSION or value.get("lock_sha256")!=digest({k:v for k,v in value.items() if k!="lock_sha256"}):
        raise res.ContractError("Invalid environment lock identity")
    return value

def observation(spec,outcome):
    validate_lock(spec["environment_lock"])
    status=outcome.get("outcome")
    clean=status=="completed" and outcome.get("cleanup_confirmed") is True
    # A completed run must match the approved staged snapshot, effective grant
    # and actual observed backend identity. Older test doubles may not attest.
    bound=(outcome.get("snapshot")==spec["snapshot_sha256"] and
           outcome.get("grant_sha256")==spec["grant_sha256"] and
           outcome.get("backend",{}).get("image")==spec["image"] and
           outcome.get("backend",{}).get("runtime")==spec["runtime"] and
           outcome.get("environment_lock_sha256")==spec["environment_lock"]["lock_sha256"])
    if spec["topology"]=="sidecars":
        expected={s["id"]:(s.get("image") or spec["image"],spec["runtime"],"trusted-functional-probe" if s.get("profile",{}).get("probe",{}).get("kind")=="exec" else "process-started") for s in spec["services"] if s["adapter"]!="sqlite"}
        actual={s["id"]:(s["image"],s["runtime"],s["readiness"]) for s in outcome.get("observed_services",[])}
        bound=bound and actual==expected
    return {"version":VERSION,"environment_lock_sha256":spec["environment_lock"]["lock_sha256"],
            "plan_sha256":spec["plan_sha256"],"workload":outcome,"clean":clean and bound,
            "identity_observed":bound,"authorized":False,
            "evidence":"candidate-owned checks; not protected verification"}
