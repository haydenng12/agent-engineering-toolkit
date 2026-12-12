"""Official ACP SDK client over supervisor Duplex, never a host subprocess.

Dependency is optional and version checked. The SDK owns protocol framing.
No authentication, host tools, arbitrary extension methods or provider calls.
"""
import asyncio
import contextlib
from importlib.metadata import PackageNotFoundError, version
import socket

from contracts.res import ContractError

SDK_VERSION="1.1.0"

def sdk():
    try:
        if version("agent-client-protocol")!=SDK_VERSION:
            raise ContractError("Unsupported ACP SDK version")
        import acp
        from acp import schema
        return acp,schema
    except (PackageNotFoundError,ImportError) as exc:
        raise ContractError("Approved ACP SDK unavailable") from exc

class SDKConnection:
    def __init__(self,channel,broker=None):
        self.channel=channel
        self.broker=broker
        self.connection=None
        self.adapter=None
        self.pumps=[]
        self.writers=[]
        self.error=None

    async def open(self,adapter):
        if self.connection is not None:
            raise ContractError("SDK bridge already connected")
        acp,models=sdk()
        from acp.exceptions import RequestError
        self.adapter=adapter
        owner=self
        class Client(acp.Client):
            async def session_update(self,session_id,update,**kwargs):
                owner.adapter.update({"sessionId":session_id,
                                      "update":update.model_dump(mode="json",by_alias=True,exclude_none=True)})
            async def request_permission(self,*args,**kwargs):
                return models.RequestPermissionResponse.model_validate({"outcome":{"outcome":"cancelled"}})
            async def deny(self,*args,**kwargs):
                raise RequestError.method_not_found("AET client capability denied")
            read_text_file=write_text_file=create_terminal=terminal_output=release_terminal=wait_for_terminal_exit=kill_terminal=deny
            async def ext_method(self,method,params):
                # ACP SDK supplies the vendor method without its leading underscore.
                if method in ("aet/context/read","_aet/context/read"):
                    try:return owner.adapter.read_context(params)
                    except ContractError:raise RequestError.method_not_found("AET context read denied") from None
                if method not in ("aet/service","_aet/service") or owner.broker is None:
                    return await self.deny()
                if owner.adapter._state!="prompting" or owner.adapter.session is None:
                    return await self.deny()
                try:
                    return await owner.broker.call(params,owner.adapter.session.provider_session_id)
                except ContractError:
                    raise RequestError.method_not_found("AET service call denied") from None
            ext_notification=create_elicitation=complete_elicitation=connect_mcp=disconnect_mcp=mcp_message=notify_mcp=deny
        a,b=socket.socketpair()
        try:
            reader,writer=await asyncio.open_connection(sock=a,limit=1024*1024)
            peer_reader,peer_writer=await asyncio.open_connection(sock=b,limit=1024*1024)
            self.writers=[writer,peer_writer]
            self.connection=acp.connect_to_agent(Client(),writer,reader)
            self.pumps=[asyncio.create_task(self._to_workload(peer_reader)),asyncio.create_task(self._from_workload(peer_writer))]
        except BaseException:
            a.close();b.close()
            raise
        return self

    async def _to_workload(self,reader):
        try:
            while data:=await reader.read(65536):
                self.channel.send(data)
        except Exception as exc:
            self.error=type(exc).__name__
            self.adapter._faulted=True
            for w in self.writers:w.close()
        finally:
            self.channel.close_input()

    async def _from_workload(self,writer):
        try:
            while True:
                data=await asyncio.to_thread(self.channel.receive,0.05)
                if data is not None:
                    writer.write(data)
                    await writer.drain()
                elif self.channel.finished.is_set():
                    break
        except Exception as exc:
            self.error=type(exc).__name__
            self.adapter._faulted=True
        finally:
            writer.close()

    async def request(self,method,params):
        if self.connection is None or self.error:
            raise ContractError("SDK bridge unavailable")
        _,s=sdk()
        if method=="initialize":
            reply=await self.connection.initialize(protocol_version=params["protocolVersion"],
                client_capabilities=s.ClientCapabilities.model_validate(params["clientCapabilities"]),
                client_info=s.Implementation.model_validate(params["clientInfo"]))
        elif method=="session/new":
            reply=await self.connection.new_session(cwd=params["cwd"],mcp_servers=[])
        elif method=="session/set_config_option":
            reply=await self.connection.set_config_option(session_id=params["sessionId"],config_id=params["configId"],value=params["value"])
        elif method=="session/prompt":
            reply=await self.connection.prompt(session_id=params["sessionId"],
                    prompt=[s.TextContentBlock.model_validate(x) for x in params["prompt"]])
        else:
            raise ContractError("Unsupported ACP SDK request")
        if self.error:
            raise ContractError("SDK transport failed")
        return reply.model_dump(mode="json",by_alias=True,exclude_none=True)

    async def notify(self,method,params):
        if self.connection is None or self.error or method!="session/cancel":
            raise ContractError("Unsupported ACP notification")
        await self.connection.cancel(session_id=params["sessionId"])

    async def close(self):
        try:
            if self.connection is not None:
                await asyncio.wait_for(self.connection.close(),2)
        finally:
            if self.broker is not None:self.broker.close()
            self.channel.close_input()
            for w in self.writers:w.close()
            for t in self.pumps:t.cancel()
            await asyncio.gather(*self.pumps,return_exceptions=True)
            for w in self.writers:
                with contextlib.suppress(OSError,TimeoutError):
                    await asyncio.wait_for(w.wait_closed(),1)
