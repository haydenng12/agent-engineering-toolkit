"""Explicit typed service calls over an existing harness connection.

No general proxy or candidate-controlled endpoint. First transport is an
operator-configured loopback test service. Paid/provider routes fail closed.
"""
import asyncio
from dataclasses import dataclass
import ipaddress
import json
import re
import time
from urllib.parse import urlsplit

from contracts.res import ContractError
from .harness_contract import require_int,require_text

MAX_BYTES=65536

@dataclass(frozen=True)
class Route:
    name:str
    endpoint:str
    max_calls:int
    max_bytes:int
    seconds:int
    kind:str="local-fixture"

def validate_route(route):
    if not isinstance(route,Route) or not isinstance(route.name,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}",route.name):
        raise ContractError("Invalid service route")
    if route.kind!="local-fixture":
        raise ContractError("Live provider/service routes disabled; no billing authorization")
    require_int(route.max_calls,"service calls",1,100)
    require_int(route.max_bytes,"service bytes",1,MAX_BYTES)
    require_int(route.seconds,"service deadline",1,30)
    u=urlsplit(route.endpoint)
    try:
        ip=ipaddress.ip_address(u.hostname or "")
        port=u.port
    except ValueError as exc:
        raise ContractError("Service endpoint must use numeric loopback") from exc
    if (u.scheme!="http" or ip.version!=4 or not ip.is_loopback or not port or
            u.netloc!=f"{ip}:{port}" or not re.fullmatch(r"/[a-zA-Z0-9/_-]{1,128}",u.path) or u.query or u.fragment):
        raise ContractError("Only explicit loopback fixture endpoint allowed")
    return str(ip),port,u.path

async def local_call(route,text,deadline):
    """Use a fixed HTTP/1.1 request through the standard HTTP client, no redirects.

    HTTP parsing is delegated to the standard library in the blocking worker;
    the fixture endpoint is trusted, so it must obey response deadlines.
    """
    # Use the standard HTTP client rather than implementing an HTTP parser.
    import http.client
    host,port,path=validate_route(route)
    body=json.dumps({"text":text},ensure_ascii=True).encode("ascii")
    def call():
        remaining=deadline-time.monotonic()
        if remaining<=0:raise ContractError("Service deadline exceeded")
        conn=http.client.HTTPConnection(host,port,timeout=min(remaining,route.seconds))
        try:
            conn.request("POST",path,body,{"Content-Type":"application/json","Connection":"close"})
            response=conn.getresponse()
            if response.status!=200 or response.getheader("Content-Type")!="application/json":
                raise ContractError("Unexpected service response")
            length=response.getheader("Content-Length")
            if length is None or not length.isdigit() or int(length)>route.max_bytes or response.getheader("Transfer-Encoding"):
                raise ContractError("Missing or excessive service length")
            raw=response.read(int(length)+1)
            if len(raw)!=int(length):
                raise ContractError("Truncated service response")
            obj=json.loads(raw)
            if not isinstance(obj,dict) or set(obj)!={"text"}:
                raise ContractError("Unexpected service payload")
            require_text(obj["text"],"service response",route.max_bytes)
            return obj
        finally:conn.close()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ContractError("Service deadline exceeded")
    try:
        return await asyncio.wait_for(asyncio.to_thread(call), remaining)
    except (OSError, ValueError, asyncio.TimeoutError, http.client.HTTPException) as exc:
        raise ContractError("Service call failed or timed out") from exc

class Broker:
    """One run/session, single in-flight call. Reserve attempts before I/O.

    Only trusted composition root creates routes. No keys or service details
    are sent to candidate. No live provider, auth or money capability claimed.
    """
    def __init__(self,routes,seconds,*,session_id=None,max_calls=100,max_bytes=MAX_BYTES*100):
        require_int(seconds,"broker deadline",1,3600)
        require_int(max_calls,"aggregate calls",1,1000)
        require_int(max_bytes,"aggregate bytes",1,MAX_BYTES*1000)
        if session_id is not None:require_text(session_id,"broker session",256)
        self.session_id=session_id
        self.max_calls=max_calls
        self.max_bytes=max_bytes
        self.reserved_bytes=0
        self.audit=[]
        self.routes={}
        for route in routes:
            validate_route(route)
            if route.name in self.routes:raise ContractError("Duplicate service route")
            self.routes[route.name]=route
        self.calls={name:0 for name in self.routes}
        self.deadline=time.monotonic()+seconds
        self.closed=False
        self.busy=False

    async def call(self,params,session_id):
        if self.closed or self.busy or time.monotonic()>=self.deadline:
            raise ContractError("Service broker unavailable")
        if not isinstance(params,dict) or set(params)!={"sessionId","route","text"} or params["sessionId"]!=session_id or not session_id:
            raise ContractError("Invalid service call identity")
        if self.session_id is not None and self.session_id!=session_id:
            raise ContractError("Broker already bound to another session")
        if not isinstance(params["route"],str) or params["route"] not in self.routes:
            raise ContractError("Unapproved service route")
        name=params["route"];route=self.routes[name]
        require_text(params["text"],"service input",route.max_bytes)
        if len(json.dumps({"text":params["text"]},ensure_ascii=True).encode("ascii"))>route.max_bytes:
            raise ContractError("Service request exceeds bytes")
        if self.calls[name]>=route.max_calls:
            raise ContractError("Service call budget exhausted")
        if sum(self.calls.values())>=self.max_calls or self.reserved_bytes+2*route.max_bytes>self.max_bytes:
            raise ContractError("Aggregate service budget exhausted")
        self.session_id=session_id
        self.reserved_bytes+=2*route.max_bytes
        self.calls[name]+=1
        entry={"route":name,"attempt":self.calls[name],"reserved_bytes":2*route.max_bytes,"outcome":"started"}
        self.audit.append(entry)
        self.busy=True
        try:
            result=await local_call(route,params["text"],min(self.deadline,time.monotonic()+route.seconds))
            entry["outcome"]="completed"
            return result
        except BaseException:
            # No retry after uncertain completion, including cancellation.
            self.closed=True
            entry["outcome"]="uncertain"
            raise
        finally:self.busy=False
    def close(self):
        self.closed=True


@dataclass(frozen=True)
class Authorization:
    session_id:str
    routes:tuple
    seconds:int
    max_calls:int
    max_bytes:int
    max_cost_microusd:int=0

def authorized_broker(raw):
    """Parse an operator-controlled grant; never expose this entrypoint to the peer."""
    from contracts import res
    data=res.parse_yaml(raw)
    required={"version","session_id","seconds","max_calls","max_bytes","max_cost_microusd","routes"}
    if not isinstance(data,dict) or set(data)!=required or type(data["version"]) is not int or data["version"]!=1:
        raise ContractError("Invalid broker authorization")
    require_text(data["session_id"],"broker session",256)
    if type(data["max_cost_microusd"]) is not int or data["max_cost_microusd"]!=0:
        raise ContractError("Only zero-cost local service authorization is supported")
    if not isinstance(data["routes"],list) or not 1<=len(data["routes"])<=32:
        raise ContractError("Invalid authorized routes")
    routes=[]
    for value in data["routes"]:
        if not isinstance(value,dict) or set(value)!={"name","endpoint","max_calls","max_bytes","seconds","kind"}:
            raise ContractError("Invalid authorized service route")
        route=Route(**value)
        validate_route(route)
        routes.append(route)
    authorization=Authorization(data["session_id"],tuple(routes),data["seconds"],data["max_calls"],data["max_bytes"])
    return Broker(authorization.routes,authorization.seconds,session_id=authorization.session_id,max_calls=authorization.max_calls,max_bytes=authorization.max_bytes)

def load_authorized_broker(path,root):
    from .sandbox_policy import external_path
    from contracts import res
    with external_path(path,root).open("rb") as stream:
        return authorized_broker(stream.read(res.MAX_BYTES+1))
