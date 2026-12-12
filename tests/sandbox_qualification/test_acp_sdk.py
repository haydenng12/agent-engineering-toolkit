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

def load_tests(loader,tests,pattern):
    return unittest.TestSuite([SDKQualification("test_sdk_over_sandbox")])
