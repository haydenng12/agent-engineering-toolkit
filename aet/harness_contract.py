"""AET harness contract v2. No provider I/O or authorization."""
from dataclasses import dataclass
from enum import Enum
import re
from typing import Protocol, runtime_checkable

from contracts.res import ContractError
from .harness import Role, Outcome

VERSION = 2

class Usage(str, Enum):
    UNAVAILABLE = "unavailable"
    ESTIMATED = "estimated"
    REPORTED = "reported"
    OBSERVED = "observed"  # reserved for trusted controller measurements

class Mode(str, Enum):
    MANAGED = "managed"
    EXTERNAL = "external"

class Auth(str, Enum):
    NONE = "none"
    PROVIDER_LOGIN = "provider-login"
    BROKER = "broker"

def require_text(value, label, limit=256):
    if not isinstance(value,str) or not value.strip() or len(value)>limit or "\0" in value:
        raise ContractError(f"Invalid {label}")
    return value

def require_digest(value):
    if not isinstance(value,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",value):
        raise ContractError("Invalid SHA-256 identity")
    return value

def require_int(value, label, minimum=0, maximum=2**53-1):
    if type(value) is not int or not minimum<=value<=maximum:
        raise ContractError(f"Invalid {label}")
    return value

@dataclass(frozen=True)
class Capability:
    versions: tuple[int,...]
    fresh_sessions: bool
    cancellation: bool
    structured_output: bool
    model_selection: bool
    resume: bool
    token_usage: Usage
    cost_usage: Usage
    auth: tuple[Auth,...]
    context_package: bool = False
    progressive_context: bool = False

@dataclass(frozen=True)
class Controls:
    """Controller-observed enforcement, NEVER inferred from harness capabilities."""
    isolation: bool = False
    readonly: bool = False
    token_cap: bool = False
    cost_cap: bool = False
    deadline: bool = False

@dataclass(frozen=True)
class Budget:
    seconds: int
    tokens: int | None
    cost_microusd: int | None
    hard_tokens: bool = True
    hard_cost: bool = True

@dataclass(frozen=True)
class Context:
    task: str
    criteria: tuple[tuple[str,str],...]
    documents: tuple[tuple[str,str],...] = ()  # name, content digest
    evidence: tuple[str,...] = ()
    prior_findings: tuple[str,...] = ()

@dataclass(frozen=True)
class Request:
    request_id: str
    run_id: str
    role: Role
    profile: str
    model: str
    mode: Mode
    snapshot: str
    policy: str
    workspace: str  # opaque controller handle, never interpreted by adapter registry
    context: Context
    budget: Budget
    context_sha256: str | None = None
    context_delivery: str = "eager"

@dataclass(frozen=True)
class Negotiation:
    version: int | None
    compatible: bool
    blockers: tuple[str,...]
    warnings: tuple[str,...]
    authorized: bool = False

def validate_request(req):
    if not isinstance(req,Request) or not isinstance(req.context,Context) or not isinstance(req.budget,Budget):
        raise ContractError("Invalid request, context or budget")
    for name in ("request_id","run_id","profile","model","workspace"):
        require_text(getattr(req,name),name)
    if not isinstance(req.role,Role) or not isinstance(req.mode,Mode):
        raise ContractError("Invalid role or execution mode")
    require_digest(req.snapshot)
    require_digest(req.policy)
    if req.context_sha256 is not None:require_digest(req.context_sha256)
    if req.context_delivery not in ("eager","progressive") or (req.context_delivery=="progressive" and req.context_sha256 is None):
        raise ContractError("Invalid context delivery")
    require_text(req.context.task,"task",65536)
    if not isinstance(req.context.criteria,tuple) or not 1<=len(req.context.criteria)<=100:
        raise ContractError("One to 100 acceptance criteria required")
    seen=set()
    for pair in req.context.criteria:
        if not isinstance(pair,tuple) or len(pair)!=2:
            raise ContractError("Invalid acceptance criterion")
        key,description=pair
        require_text(key,"criterion ID",80)
        require_text(description,"criterion description",4096)
        if key in seen:
            raise ContractError("Duplicate acceptance criterion")
        seen.add(key)
    docs=req.context.documents
    if not isinstance(docs,tuple) or len(docs)>100:
        raise ContractError("Invalid document references")
    names=set()
    for pair in docs:
        if not isinstance(pair,tuple) or len(pair)!=2:
            raise ContractError("Invalid document reference")
        name,digest=pair
        require_text(name,"document name")
        require_digest(digest)
        if name in names:
            raise ContractError("Duplicate document name")
        names.add(name)
    for group in (req.context.evidence,req.context.prior_findings):
        if not isinstance(group,tuple) or len(group)>100:
            raise ContractError("Invalid context references")
        for item in group:
            require_digest(item)
    require_int(req.budget.seconds,"deadline",1,86400)
    for name in ("tokens","cost_microusd"):
        value=getattr(req.budget,name)
        if value is not None:
            require_int(value,name,1 if name=="tokens" else 0)
    for name in ("hard_tokens","hard_cost"):
        if type(getattr(req.budget,name)) is not bool:
            raise ContractError("Invalid hard budget flag")
    return req

def negotiate(req, cap, controls, auth):
    validate_request(req)
    if not isinstance(cap.versions,tuple) or any(type(v) is not int or v<1 for v in cap.versions):
        raise ContractError("Invalid protocol versions")
    if not isinstance(cap.auth,tuple) or any(not isinstance(a,Auth) for a in cap.auth):
        raise ContractError("Invalid authentication capabilities")
    for flag in (cap.fresh_sessions,cap.cancellation,cap.structured_output,cap.model_selection,cap.resume,cap.context_package,cap.progressive_context,
                 controls.isolation,controls.readonly,controls.token_cap,controls.cost_cap,controls.deadline):
        if type(flag) is not bool:
            raise ContractError("Invalid capability flag")
    for usage in (cap.token_usage,cap.cost_usage):
        if not isinstance(usage,Usage) or usage is Usage.OBSERVED:
            raise ContractError("Provider cannot claim controller-observed usage")
    blockers=[]
    warnings=[]
    if VERSION not in cap.versions:
        blockers.append("unsupported AET contract version")
    if not isinstance(auth,Auth) or auth not in cap.auth:
        blockers.append("unsupported authentication method")
    if req.context_sha256 is not None and not cap.context_package:
        blockers.append("verified context package delivery unavailable")
    if req.context_delivery=="progressive" and not cap.progressive_context:
        blockers.append("progressive context unavailable")
    if req.mode is Mode.EXTERNAL:
        blockers.append("external sessions cannot be managed or certified as sandboxed")
    for supported, reason in (
        (cap.fresh_sessions,"fresh sessions unavailable"),
        (cap.cancellation,"cancellation unavailable"),
        (cap.structured_output,"structured results unavailable"),
        (cap.model_selection,"requested model cannot be verified"),
        (controls.isolation,"external isolation not established"),
        (controls.deadline,"trusted deadline enforcement not established"),
        (req.role not in (Role.REVIEWER,Role.EXPLORER) or controls.readonly,"read-only isolation not established for reviewer/explorer")):
        if not supported:
            blockers.append(reason)
    for limit,hard,enforced,usage,label in (
        (req.budget.tokens,req.budget.hard_tokens,controls.token_cap,cap.token_usage,"token"),
        (req.budget.cost_microusd,req.budget.hard_cost,controls.cost_cap,cap.cost_usage,"cost")):
        if limit is None:
            blockers.append(f"{label} budget not specified")
        elif hard and not enforced:
            blockers.append(f"hard {label} cap not enforceable")
        elif not enforced:
            if usage is Usage.UNAVAILABLE:
                blockers.append(f"{label} usage unavailable for soft budget")
            else:
                warnings.append(f"{label} budget is advisory; overshoot possible")
    return Negotiation(VERSION if VERSION in cap.versions else None,not blockers,tuple(blockers),tuple(warnings))

@dataclass(frozen=True)
class Session:
    request_id: str
    provider_session_id: str

@dataclass(frozen=True)
class Event:
    session_id: str
    sequence: int
    kind: str
    text: str

@dataclass(frozen=True)
class Result:
    request_id: str
    session_id: str
    snapshot: str
    outcome: Outcome
    payload: dict | None
    tokens: int | None = None
    cost_microusd: int | None = None

@runtime_checkable
class Adapter(Protocol):
    """Async contract; supervisor owns connection and process lifetime."""
    def capabilities(self) -> Capability: ...
    async def start(self, request: Request) -> Session: ...
    async def prompt(self, session: Session) -> Result: ...
    async def cancel(self, session: Session) -> None: ...
    async def close(self, session: Session | None = None) -> None: ...
    def events(self, session: Session, *, after: int, limit: int) -> tuple[Event,...]: ...

def validate_result(req, session, result):
    validate_request(req)
    if not isinstance(session,Session) or session.request_id!=req.request_id:
        raise ContractError("Session identity mismatch")
    require_text(session.provider_session_id,"session identity")
    if not isinstance(result,Result):
        raise ContractError("Invalid result")
    if (result.request_id,result.session_id,result.snapshot)!=(req.request_id,session.provider_session_id,req.snapshot):
        raise ContractError("Result identity mismatch")
    if not isinstance(result.outcome,Outcome):
        raise ContractError("Invalid outcome")
    for value,limit in ((result.tokens,req.budget.tokens),(result.cost_microusd,req.budget.cost_microusd)):
        if value is not None:
            require_int(value,"reported usage")
            if limit is not None and value>limit:
                raise ContractError("Reported budget exceeded")
    if result.outcome is not Outcome.COMPLETED:
        if result.payload is not None:
            raise ContractError("Non-completed result cannot carry a verdict")
        return result
    from .harness_payloads import validate_payload
    validate_payload(req,result.payload)
    return result
