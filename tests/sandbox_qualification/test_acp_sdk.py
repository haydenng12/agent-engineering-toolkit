"""No-model SDK interoperability test against an actual isolated fixture peer."""
import asyncio
import dataclasses
import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"sandbox_real"))
from test_docker import DockerTests as Fixture
from aet import sandbox as sb, acp_sdk_bridge as bridge, harness_contract as h
from aet.acp_adapter import ACPAdapter
from aet.harness import Role,Outcome

PEER=r'''
import json,sys
sid="fixture-session"
config=[{"id":"model","name":"Model","category":"model","type":"select","currentValue":"fixture-model","options":[{"value":"fixture-model","name":"Fixture"}]}]
def send(value): print(json.dumps(value),flush=True)
for line in sys.stdin:
    r=json.loads(line)
    method=r["method"]
    if method=="initialize": result={"protocolVersion":1,"agentCapabilities":{},"authMethods":[]}
    elif method=="session/new": result={"sessionId":sid,"configOptions":config}
    elif method=="session/prompt":
        payload={"version":2,"role":"explorer","manifest_sha256":"sha256:"+"a"*64,"answers":[],"evidence":[],"limitations":["fixture"]}
        send({"jsonrpc":"2.0","method":"session/update","params":{"sessionId":sid,"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":json.dumps(payload)}}}})
        result={"stopReason":"end_turn"}
    else: raise RuntimeError(method)
    send({"jsonrpc":"2.0","id":r["id"],"result":result})
'''
class SDKQualification(Fixture):
    def test_sdk_over_sandbox(self):
        async def run():
            channel=sb.Duplex()
            transport=bridge.SDKConnection(channel)
            adapter=ACPAdapter(transport,"/workspace")
            task=asyncio.create_task(asyncio.to_thread(sb.execute,self.root,self.state,self.grant,Role.EXPLORER,
                      ["python","-I","-S","-c",PEER],channel=channel))
            try:
                await transport.open(adapter)
                d="sha256:"+"a"*64
                req=h.Request("request","run",Role.EXPLORER,"fixture","fixture-model",h.Mode.MANAGED,d,d,"fixture",
                          h.Context("Inspect",(("AC1","No model calls"),)),h.Budget(20,100,0))
                session=await asyncio.wait_for(adapter.start(req),15)
                result=await asyncio.wait_for(adapter.prompt(session),10)
                self.assertEqual(result.outcome,Outcome.COMPLETED)
                self.assertEqual(result.payload["role"],"explorer")
            finally:
                await adapter.close()
                observation=await asyncio.wait_for(task,40)
                self.assertTrue(observation["cleanup_confirmed"],observation)
                self.assertEqual(observation["outcome"],"completed",observation)
        asyncio.run(run())

    def test_mediated_local_service(self):
        from aet.service_broker import Broker,Route
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        import threading
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.server.calls+=1
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                data=json.dumps({"text":body["text"].upper()}).encode()
                self.send_response(200);self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler);server.calls=0
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            peer=PEER.replace('        payload={"version":2',"""
        import socket
        assert set(n for _,n in socket.if_nameindex())=={"lo"}
        send({"jsonrpc":"2.0","id":99,"method":"_aet/service","params":{"sessionId":sid,"route":"echo","text":"hello"}})
        answer=json.loads(sys.stdin.readline())
        assert answer["result"]=={"text":"HELLO"},answer
        send({"jsonrpc":"2.0","id":100,"method":"_aet/service","params":{"sessionId":sid,"route":"echo","text":"again"}})
        assert "error" in json.loads(sys.stdin.readline())
        payload={"version":2""")
            async def run():
                channel=sb.Duplex()
                broker=Broker([Route("echo",f"http://127.0.0.1:{server.server_port}/echo",1,1024,5)],20)
                transport=bridge.SDKConnection(channel,broker=broker)
                adapter=ACPAdapter(transport,"/workspace")
                task=asyncio.create_task(asyncio.to_thread(sb.execute,self.root,self.state,self.grant,Role.EXPLORER,
                         ["python","-I","-S","-c",peer],channel=channel))
                try:
                    await transport.open(adapter)
                    d="sha256:"+"a"*64
                    req=h.Request("request","run",Role.EXPLORER,"fixture","fixture-model",h.Mode.MANAGED,d,d,"fixture",
                                 h.Context("Inspect",(("AC1","Local service"),)),h.Budget(20,100,0))
                    session=await asyncio.wait_for(adapter.start(req),15)
                    result=await asyncio.wait_for(adapter.prompt(session),10)
                    self.assertEqual(result.outcome,Outcome.COMPLETED)
                    self.assertEqual(server.calls,1)
                finally:
                    await adapter.close()
                    observation=await asyncio.wait_for(task,40)
                    self.assertTrue(observation["cleanup_confirmed"],observation)
                    self.assertEqual(observation["outcome"],"completed",observation)
            asyncio.run(run())
        finally:server.shutdown();server.server_close();thread.join(timeout=5)

    def test_icm_context_delivery(self):
        from aet import icm,context_workspace as cw,project
        migration=icm.migration(self.root)
        icm.migration(self.root,apply=True,approved_digest=migration["migration_sha256"])
        d="sha256:"+"a"*64
        task_path=self.state.parent/"task.json"
        task_path.write_bytes(project.json_bytes({"task":"Inspect fixture","criteria":[["AC1","No model calls"]],"snapshot":d,"policy":d,"evidence":[],"prior_findings":[]}))
        workspace=self.state.parent/"icm-context"
        plan=cw.plan(self.root,"explorer",task_path)
        cw.prepare(self.root,"explorer",task_path,[],32768,workspace,plan["context_sha256"])
        peer=PEER.replace('        payload={"version":2',"""
        prompt=json.loads(r['params']['prompt'][0]['text'])
        assert prompt['context_sha256'].startswith('sha256:')
        docs={f['path']:f['text'] for f in prompt['context_files']}
        assert 'Read CONTEXT.md' in docs['AGENTS.md']
        assert '## Inputs' in docs['01_explore/CONTEXT.md']
        assert '_shared/project.md' in docs and '_shared/policy.md' not in docs
        payload={"version":2""")
        async def run():
            channel=sb.Duplex()
            transport=bridge.SDKConnection(channel)
            adapter=ACPAdapter(transport,"/workspace",context_package=workspace)
            task=asyncio.create_task(asyncio.to_thread(sb.execute,self.root,self.state,self.grant,Role.EXPLORER,
                      ["python","-I","-S","-c",peer],channel=channel))
            try:
                await transport.open(adapter)
                req=h.Request("request","run",Role.EXPLORER,"fixture","fixture-model",h.Mode.MANAGED,d,d,"fixture",
                              cw.harness_context(workspace,plan["context_sha256"]),h.Budget(20,100,0),plan["context_sha256"])
                session=await asyncio.wait_for(adapter.start(req),15)
                result=await asyncio.wait_for(adapter.prompt(session),10)
                self.assertEqual(result.outcome,Outcome.COMPLETED)
            finally:
                await adapter.close()
                observation=await asyncio.wait_for(task,40)
                self.assertTrue(observation["cleanup_confirmed"],observation)
                self.assertEqual(observation["outcome"],"completed",observation)
        asyncio.run(run())

    def test_progressive_icm_context_delivery(self):
        from aet import icm,context_workspace as cw,project
        migration=icm.migration(self.root)
        icm.migration(self.root,apply=True,approved_digest=migration["migration_sha256"])
        d="sha256:"+"a"*64
        task_path=self.state.parent/"task.json"
        task_path.write_bytes(project.json_bytes({"task":"Inspect fixture","criteria":[["AC1","No model calls"]],"snapshot":d,"policy":d,"evidence":[],"prior_findings":[]}))
        workspace=self.state.parent/"icm-context"
        plan=cw.plan(self.root,"explorer",task_path,delivery="progressive")
        cw.prepare(self.root,"explorer",task_path,[],32768,workspace,plan["context_sha256"],delivery="progressive")
        peer=PEER.replace('        payload={"version":2',"""
        prompt=json.loads(r['params']['prompt'][0]['text'])
        assert prompt['context_sha256'].startswith('sha256:')
        docs={f['path']:f['text'] for f in prompt['context_files']}
        assert 'Read CONTEXT.md' in docs['AGENTS.md']
        assert '## Inputs' in docs['01_explore/CONTEXT.md']
        assert '_shared/project.md' not in docs
        assert '_shared/policy.md' not in {f['path'] for f in prompt['context_catalog']}
        for i,entry in enumerate(prompt['context_catalog']):
            if entry['path'] in docs:continue
            send({"jsonrpc":"2.0","id":100+i,"method":"_aet/context/read","params":{"sessionId":sid,"path":entry['path']}})
            answer=json.loads(sys.stdin.readline())
            assert answer['result']['sha256']==entry['sha256'],answer
            docs[entry['path']]=answer['result']['text']
        assert '_shared/project.md' in docs
        send({"jsonrpc":"2.0","id":199,"method":"_aet/context/read","params":{"sessionId":sid,"path":"../outside"}})
        assert "error" in json.loads(sys.stdin.readline())
        payload={"version":2""")
        async def run():
            channel=sb.Duplex()
            transport=bridge.SDKConnection(channel)
            adapter=ACPAdapter(transport,"/workspace",context_package=workspace)
            task=asyncio.create_task(asyncio.to_thread(sb.execute,self.root,self.state,self.grant,Role.EXPLORER,
                      ["python","-I","-S","-c",peer],channel=channel))
            try:
                await transport.open(adapter)
                req=h.Request("request","run",Role.EXPLORER,"fixture","fixture-model",h.Mode.MANAGED,d,d,"fixture",
                              cw.harness_context(workspace,plan["context_sha256"]),h.Budget(20,100,0),plan["context_sha256"],"progressive")
                session=await asyncio.wait_for(adapter.start(req),15)
                result=await asyncio.wait_for(adapter.prompt(session),10)
                self.assertEqual(result.outcome,Outcome.COMPLETED)
            finally:
                await adapter.close()
                observation=await asyncio.wait_for(task,40)
                self.assertTrue(observation["cleanup_confirmed"],observation)
                self.assertEqual(observation["outcome"],"completed",observation)
        asyncio.run(run())

def load_tests(loader,tests,pattern):
    return unittest.TestSuite(SDKQualification(n) for n in ("test_sdk_over_sandbox","test_mediated_local_service","test_icm_context_delivery","test_progressive_icm_context_delivery"))

