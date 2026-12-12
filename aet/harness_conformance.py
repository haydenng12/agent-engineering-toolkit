"""Reusable harness conformance scenarios for trusted disposable test adapters.

Calling these functions executes adapter methods. Never load a factory from a
candidate checkout or use a paid/live provider without separate authorization.
These checks are behavioral tests, not security certification.
"""
from dataclasses import replace
from contracts.res import ContractError
from .harness import Role, Outcome
from .harness_contract import Adapter, validate_result, require_text

async def exercise_completed(factory, request):
    """Exercise start, prompt, event paging and close against an injected fixture."""
    adapter=factory()
    if not isinstance(adapter,Adapter):
        raise ContractError("Adapter does not implement v2 contract")
    session=None
    try:
        session=await adapter.start(request)
        if session.request_id!=request.request_id:
            raise ContractError("Conformance session identity mismatch")
        require_text(session.provider_session_id,"session identity")
        result=validate_result(request,session,await adapter.prompt(session))
        if result.outcome is not Outcome.COMPLETED:
            raise ContractError("Expected completed conformance fixture")
        cursor=0
        for _ in range(4097):
            batch=adapter.events(session,after=cursor,limit=1)
            if not isinstance(batch,tuple) or len(batch)>1:
                raise ContractError("Invalid event page")
            if not batch:
                return session
            event=batch[0]
            if event.session_id!=session.provider_session_id or type(event.sequence) is not int or event.sequence<=cursor:
                raise ContractError("Invalid event identity or sequence")
            cursor=event.sequence
        raise ContractError("Event stream exceeded conformance bound")
    finally:
        await adapter.close(session)

async def exercise_independence(factory, implementation, review):
    """Two task fixtures; caller provides separate request IDs and snapshots."""
    if implementation.role is not Role.IMPLEMENTER or review.role is not Role.REVIEWER or implementation.request_id==review.request_id:
        raise ContractError("Conformance requires distinct implementation and review requests")
    a=await exercise_completed(factory,implementation)
    b=await exercise_completed(factory,review)
    if a.provider_session_id==b.provider_session_id:
        raise ContractError("Harness reused session across roles")
    return {"implementation":a.provider_session_id,"review":b.provider_session_id,
            "certified":False}
