"""Provider-neutral harness contract. No provider execution or authorization here."""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable
import re

from contracts.res import ContractError


class Role(str, Enum):
    IMPLEMENTER = "implementer"
    REVIEWER = "reviewer"
    EXPLORER = "explorer"


class Outcome(str, Enum):
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class Capabilities:
    adapter_id: str
    adapter_version: str
    external_sandbox: bool
    readonly_workspace: bool
    fresh_sessions: bool
    cancellation: bool
    usage_reporting: bool
    structured_results: bool


@dataclass(frozen=True)
class Request:
    request_id: str
    run_id: str
    role: Role
    model: str
    task: str
    snapshot_digest: str
    policy_digest: str
    workspace_handle: str  # opaque trusted supervisor handle, not a host path
    max_seconds: int
    max_tokens: int
    max_cost_cents: int


@dataclass(frozen=True)
class Session:
    request_id: str
    session_id: str


@dataclass(frozen=True)
class Event:
    session_id: str
    sequence: int
    kind: str
    message: str  # untrusted output; controller is responsible for redaction


@dataclass(frozen=True)
class Result:
    request_id: str
    session_id: str
    input_snapshot_digest: str
    outcome: Outcome
    output: str
    reported_tokens: int | None
    reported_cost_cents: int | None


@runtime_checkable
class Harness(Protocol):
    """Trusted installed adapter; provider output is never an authority."""
    def capabilities(self) -> Capabilities: ...
    def start(self, request: Request) -> Session: ...
    def events(self, session: Session, *, after: int, limit: int) -> tuple[Event, ...]: ...
    def result(self, session: Session) -> Result | None: ...
    def cancel(self, session: Session) -> None: ...
    def close(self, session: Session) -> None: ...


def validate_request(request: Request, capability: Capabilities):
    if not isinstance(request.role,Role):
        raise ContractError("Invalid harness role")
    for value in (request.request_id,request.run_id,request.model,request.task,request.workspace_handle,
                  capability.adapter_id,capability.adapter_version):
        if not isinstance(value,str) or not value.strip() or len(value)>65536:
            raise ContractError("Invalid harness identity or task")
    for digest in (request.snapshot_digest,request.policy_digest):
        if not isinstance(digest,str) or not re.fullmatch(r"sha256:[a-f0-9]{64}",digest):
            raise ContractError("Invalid snapshot or policy digest")
    if any(type(v) is not int or v<=0 for v in (request.max_seconds,request.max_tokens,request.max_cost_cents)):
        raise ContractError("Invalid harness budget")
    required=(capability.external_sandbox,capability.fresh_sessions,capability.cancellation,
              capability.usage_reporting,capability.structured_results)
    if any(v is not True for v in required) or (request.role in (Role.REVIEWER, Role.EXPLORER) and capability.readonly_workspace is not True):
        raise ContractError("Harness does not declare mandatory capability")
    # Self-declared capabilities are necessary, never sufficient authorization.
    return request


def validate_session(request: Request, session: Session, used_session_ids):
    if session.request_id!=request.request_id or not isinstance(session.session_id,str) or not session.session_id.strip():
        raise ContractError("Harness session identity mismatch")
    if session.session_id in used_session_ids:
        raise ContractError("Harness session reused; independent context required")
    return session


def validate_result(request: Request, session: Session, result: Result):
    if result.request_id!=request.request_id or result.session_id!=session.session_id or result.input_snapshot_digest!=request.snapshot_digest:
        raise ContractError("Stale or mismatched harness result")
    if not isinstance(result.outcome,Outcome) or not isinstance(result.output,str) or len(result.output)>1024*1024:
        raise ContractError("Invalid harness result")
    for value,maximum in ((result.reported_tokens,request.max_tokens),(result.reported_cost_cents,request.max_cost_cents)):
        if value is None and result.outcome is not Outcome.COMPLETED:
            continue
        if type(value) is not int or not 0<=value<=maximum:
            raise ContractError("Missing or excessive reported usage")
    # Completion means provider finished; it is not review approval or verified code.
    return result


def validate_events(session: Session, events: tuple[Event, ...], *, after: int, limit: int):
    """Check ordering and bounded delivery; provider event text remains untrusted."""
    if type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 1000:
        raise ContractError("Invalid event cursor or limit")
    if not isinstance(events,tuple) or len(events)>limit:
        raise ContractError("Invalid or excessive event batch")
    cursor=after
    for event in events:
        if not isinstance(event,Event) or event.session_id!=session.session_id:
            raise ContractError("Event session mismatch")
        if type(event.sequence) is not int or event.sequence<=cursor:
            raise ContractError("Event sequence is not strictly increasing")
        if not isinstance(event.kind,str) or not event.kind.strip() or len(event.kind)>128 or not isinstance(event.message,str) or len(event.message)>65536:
            raise ContractError("Invalid event payload")
        cursor=event.sequence
    return cursor
