import asyncio
import contextlib
import dataclasses as dc
import io
import json
from pathlib import Path
import tempfile
import unittest

from aet import acp_adapter as acp, cli, harness_contract as h, harness_payloads as p
from aet import harness_registry as reg, harness_lifecycle as life, project
from aet.harness import Role, Outcome
from contracts.res import ContractError
from jsonschema import Draft202012Validator

DIGEST="sha256:"+"a"*64
OTHER="sha256:"+"b"*64
PAYLOAD={"version":2,"role":"implementer","summary":"Done","changed_paths":["src/a.py"],"limitations":[]}
REVIEW={"version":2,"role":"reviewer","verdict":"pass","criteria":[{"id":"AC1","status":"passed","evidence":[DIGEST]}],"findings":[],"limitations":[]}

def request(**kwargs):
    r=h.Request("request","run",Role.IMPLEMENTER,"coding","model-a",h.Mode.MANAGED,DIGEST,OTHER,"handle",
                h.Context("Fix bug",(("AC1","Works"),),(("requirements",DIGEST),),(DIGEST,),()),
                h.Budget(30,100,0))
    return dc.replace(r,**kwargs)

def capability(**kwargs):
    return dc.replace(h.Capability((2,),True,True,True,True,False,h.Usage.REPORTED,h.Usage.ESTIMATED,(h.Auth.NONE,)),**kwargs)

def controls(**kwargs):
    return dc.replace(h.Controls(True,True,True,True,True),**kwargs)

class ContractTests(unittest.TestCase):
    def test_negotiation(self):
        result=h.negotiate(request(),capability(),controls(),h.Auth.NONE)
        self.assertTrue(result.compatible)
        self.assertFalse(result.authorized)
        self.assertEqual(result.version,2)
        for name in ("fresh_sessions","cancellation","structured_output","model_selection"):
            self.assertFalse(h.negotiate(request(),capability(**{name:False}),controls(),h.Auth.NONE).compatible)
        for name in ("isolation","deadline","token_cap","cost_cap"):
            self.assertFalse(h.negotiate(request(),capability(),controls(**{name:False}),h.Auth.NONE).compatible)
        self.assertFalse(h.negotiate(request(role=Role.REVIEWER),capability(),controls(readonly=False),h.Auth.NONE).compatible)
        self.assertFalse(h.negotiate(request(mode=h.Mode.EXTERNAL),capability(),controls(),h.Auth.NONE).compatible)
        self.assertFalse(h.negotiate(request(),capability(versions=(1,)),controls(),h.Auth.NONE).compatible)
        self.assertFalse(h.negotiate(request(),capability(),controls(),h.Auth.BROKER).compatible)
        self.assertFalse(h.negotiate(request(),capability(),controls(),"none").compatible)

    def test_soft_and_hard_budget(self):
        r=request(budget=h.Budget(30,10,1,False,False))
        result=h.negotiate(r,capability(),controls(token_cap=False,cost_cap=False),h.Auth.NONE)
        self.assertTrue(result.compatible)
        self.assertEqual(len(result.warnings),2)
        self.assertFalse(h.negotiate(r,capability(token_usage=h.Usage.UNAVAILABLE),controls(token_cap=False),h.Auth.NONE).compatible)
        self.assertFalse(h.negotiate(request(budget=h.Budget(30,None,None)),capability(),controls(),h.Auth.NONE).compatible)

    def test_bad_request_and_capability(self):
        for k,v in (("request_id",""),("role","reviewer"),("mode","external"),("snapshot","bad"),("context",None),
                    ("budget",None),("policy","sha256:"+"a"*63),("workspace","a\0b")):
            with self.subTest(k=k),self.assertRaises(ContractError):
                h.validate_request(request(**{k:v}))
        for c in (h.Context("",(("AC1","ok"),)),h.Context("task",()),h.Context("task",(("x",),)),
                  h.Context("task",(("x","ok"),("x","dup"))),h.Context("task",(("x","ok"),),documents=[]),
                  h.Context("task",(("x","ok"),),documents=(("a",),)),
                  h.Context("task",(("x","ok"),),documents=(("a",DIGEST),("a",OTHER))),
                  h.Context("task",(("x","ok"),),evidence=["bad"]),
                  h.Context("task",(("x","ok"),),prior_findings=("bad",))):
            with self.assertRaises(ContractError):
                h.validate_request(request(context=c))
        for b in (h.Budget(0,1,0),h.Budget(30,True,0),h.Budget(30,1,-1),h.Budget(30,1,0,"yes",True)):
            with self.assertRaises(ContractError):
                h.validate_request(request(budget=b))
        with self.assertRaises(ContractError):
            h.validate_request(None)
        for cap in (capability(versions=[2]),capability(versions=(True,)),capability(auth=("none",)),
                    capability(fresh_sessions=1),capability(token_usage=h.Usage.OBSERVED),capability(cost_usage="reported")):
            with self.assertRaises(ContractError):
                h.negotiate(request(),cap,controls(),h.Auth.NONE)

    def test_payloads_and_result(self):
        Draft202012Validator.check_schema(p.schema())
        r=request()
        s=h.Session(r.request_id,"sid")
        result=h.Result(r.request_id,"sid",DIGEST,Outcome.COMPLETED,PAYLOAD,10,0)
        self.assertEqual(h.validate_result(r,s,result),result)
        for k,v in (("request_id","wrong"),("session_id","wrong"),("snapshot",OTHER),("outcome","pass"),("tokens",101),
                    ("cost_microusd",1),("tokens",True),("payload",None),("payload",{**PAYLOAD,"extra":True}),
                    ("payload",REVIEW),("outcome",Outcome.FAILED)):
            with self.assertRaises(ContractError):
                h.validate_result(r,s,dc.replace(result,**{k:v}))
        self.assertEqual(h.validate_result(r,s,dc.replace(result,outcome=Outcome.FAILED,payload=None)).outcome,Outcome.FAILED)
        rr=request(role=Role.REVIEWER)
        p.validate_payload(rr,REVIEW)
        for criteria in ([],[REVIEW["criteria"][0]]*2,[{"id":"other","status":"passed","evidence":[DIGEST]}],
                         [{"id":"AC1","status":"passed","evidence":[OTHER]}],[{"id":"AC1","status":"passed","evidence":[]}],
                         [{"id":"AC1","status":"failed","evidence":[DIGEST]}]):
            with self.assertRaises(ContractError):
                p.validate_payload(rr,{**REVIEW,"criteria":criteria})
        with self.assertRaises(ContractError):
            p.validate_payload(rr,{**REVIEW,"findings":[{"severity":"blocking","path":None,"description":"bug"}]})
        self.assertEqual(p.parse_payload(json.dumps(PAYLOAD)),PAYLOAD)
        for raw in (None,"{" ,"{}"*600000,'{"x":1,"x":2}','{"x":NaN}'):
            with self.assertRaises(ContractError):
                p.parse_payload(raw)

def profiles():
    return {"version":1,"profiles":{"coding":{"adapter":"acp","models":["model-a"],"auth":"none","credential_ref":None,
                 "roles":["implementer","reviewer"],"mode":"managed"}}}

class RegistryLedgerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()

    def test_registry_selection_and_factory(self):
        parsed=reg.parse_profiles(json.dumps(profiles()).encode())
        registry=reg.Registry(parsed)
        profile=registry.select("coding",Role.IMPLEMENTER,"model-a",h.Mode.MANAGED)
        self.assertFalse(registry.describe()[0]["adapter_registered"])
        for args in (("missing",Role.IMPLEMENTER,"model-a",h.Mode.MANAGED),
                     ("coding",Role.IMPLEMENTER,"wrong",h.Mode.MANAGED),
                     ("coding",Role.IMPLEMENTER,"model-a",h.Mode.EXTERNAL)):
            with self.assertRaises(ContractError):
                registry.select(*args)
        with self.assertRaises(ContractError):
            registry.factory(profile)
        factory=lambda: None
        registry=reg.Registry(parsed,{"acp":factory})
        self.assertIs(registry.factory(profile),factory)
        self.assertTrue(registry.describe()[0]["adapter_registered"])
        with self.assertRaises(ContractError):
            registry.factory(dc.replace(profile,adapter="other"))
        with self.assertRaises(ContractError):
            reg.Registry(parsed,{"acp":1})

    def test_bad_profiles(self):
        for value in ([],{},{"version":True,"profiles":{}},{"version":1,"profiles":[]},{"version":1,"profiles":{"bad/name":{}}}):
            with self.assertRaises(ContractError):
                reg.parse_profiles(json.dumps(value).encode())
        for k,v in (("adapter","module:factory"),("models",[]),("models",["a","a"]),("models",[1]),
                    ("auth","bad"),("mode","bad"),("roles",[]),("roles",["reviewer","reviewer"]),
                    ("credential_ref","secret"),("command",["bash"])):
            data=profiles();data["profiles"]["coding"][k]=v
            with self.assertRaises(ContractError):
                reg.parse_profiles(json.dumps(data).encode())
        data=profiles();data["profiles"]["coding"].update(auth="broker",credential_ref="key-ref")
        self.assertEqual(reg.parse_profiles(json.dumps(data).encode())["coding"].credential_ref,"key-ref")
        data["profiles"]["coding"]["credential_ref"]="api key value"
        with self.assertRaises(ContractError):
            reg.parse_profiles(json.dumps(data).encode())

    def test_profiles_cli(self):
        root=self.root/"project";root.mkdir()
        path=self.root/"profiles.json";path.write_text(json.dumps(profiles()))
        proposal=project.discover(root)
        project.initialize(root,proposal,apply=True)
        def call(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()):
                code=cli.main(["--project",str(root),"harness",*args,"--profiles",str(path)])
            return code,out.getvalue()
        self.assertEqual(call("list")[0],0)
        self.assertEqual(call("plan")[0],2)
        project.set_field(root,"review","implementer",{"adapter":"acp","model":"model-a"},"confirmed","owner",None,apply=True)
        self.assertEqual(call("plan")[0],2)
        project.set_field(root,"review","implementer",{"profile":"coding","model":"model-a"},"confirmed","owner",None,apply=True)
        code,result=call("plan")
        self.assertEqual(code,1)
        self.assertFalse(json.loads(result)["authorized"])
        with self.assertRaises(ContractError):
            project.set_field(root,"review","implementer",{"adapter":"acp","profile":"coding","model":"model-a"},"confirmed","owner",None)
        local=root/"profiles.json";local.write_text(path.read_text())
        with self.assertRaises(ContractError):
            reg.load_profiles(local,root)
        # Symlink creation may require privileges on Windows; use POSIX test only
        # when supported. The actual path containment check above is mandatory.
        import os
        if os.name!="nt":
            link=self.root/"alias";link.symlink_to(path)
            with self.assertRaises(ContractError):
                reg.load_profiles(link,root)

    def test_persistent_ledger(self):
        path=self.root/"sessions.sqlite"
        ledger=life.Ledger(path)
        r=request();ledger.create(r)
        with self.assertRaises(ContractError):
            ledger.create(r)
        with self.assertRaises(ContractError):
            ledger.get("missing")
        for expected,target,sid in (("created","completed",None),("starting","running",None),("created","starting","bad"),("running","completed",None)):
            with self.assertRaises(ContractError):
                ledger.transition(r.request_id,expected,target,sid)
        ledger.transition(r.request_id,"created","starting")
        ledger.transition(r.request_id,"starting","running","sid")
        second=life.Ledger(path)
        self.assertEqual(second.get(r.request_id)["state"],"running")
        review=request(request_id="review",role=Role.REVIEWER)
        second.create(review);second.transition("review","created","starting")
        with self.assertRaises(ContractError):
            second.transition("review","starting","running","sid")
        second.transition("review","starting","running","other")
        second.transition("review","running","cancelling")
        second.transition("review","cancelling","cancelled")
        second.transition("review","cancelled","closed")
        self.assertEqual(second.get("review")["outcome"],"cancelled")
        self.assertEqual(second.interrupt_active("run"),1)
        self.assertEqual(second.get("request")["state"],"interrupted")
        second.transition("request","interrupted","closed")
        self.assertEqual(second.interrupt_active("run"),0)

class ScriptedConnection:
    def __init__(self,model="model-a",version=1,stop="end_turn",output=None):
        self.model=model;self.version=version;self.stop=stop;self.output=PAYLOAD if output is None else output
        self.adapter=None;self.calls=[];self.closed=False;self.wait=None;self.entered=None
        self.replies={}
    def options(self):
        return [{"id":"model","category":"model","type":"select","currentValue":self.model,
                 "options":[{"value":"model-a"},{"group":"g","options":[{"value":"model-b"}]}]}]
    async def request(self,method,params):
        self.calls.append((method,params))
        if method in self.replies:
            return self.replies[method]
        if method=="initialize":
            return {"protocolVersion":self.version}
        if method=="session/new":
            return {"sessionId":"sid","configOptions":self.options()}
        if method=="session/set_config_option":
            self.model=params["value"]
            return {"configOptions":self.options()}
        if self.entered is not None:
            self.entered.set()
            await self.wait.wait()
        if self.stop=="end_turn":
            self.adapter.update({"sessionId":"sid","update":{"sessionUpdate":"agent_thought_chunk","content":{"type":"text","text":"private"}}})
            raw=json.dumps(self.output)
            for chunk in (raw[:20],raw[20:]):
                self.adapter.update({"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":chunk}}})
        return {"stopReason":self.stop}
    async def notify(self,method,params):
        self.calls.append((method,params))
    async def close(self):
        self.closed=True

class ACPTests(unittest.IsolatedAsyncioTestCase):
    def adapter(self,**kw):
        connection=ScriptedConnection(**kw)
        adapter=acp.ACPAdapter(connection,"/isolated/workspace")
        connection.adapter=adapter
        return adapter,connection

    async def test_happy_path_conformance(self):
        a,c=self.adapter()
        self.assertIsInstance(a,h.Adapter)
        self.assertEqual(a.capabilities().token_usage,h.Usage.UNAVAILABLE)
        s=await a.start(request(model="model-b"))
        self.assertEqual(c.calls[0][1]["clientCapabilities"],{})
        self.assertEqual(c.calls[1][1]["mcpServers"],[])
        self.assertEqual(c.calls[2][0],"session/set_config_option")
        result=await a.prompt(s)
        self.assertEqual(result.payload,PAYLOAD)
        self.assertEqual(result.tokens,None)
        events=a.events(s,after=0,limit=10)
        self.assertEqual([e.sequence for e in events],[1,2,3])
        self.assertEqual(events[0].text,"")
        self.assertEqual(len(a.events(s,after=2,limit=1)),1)
        with self.assertRaises(ContractError):
            a.events(s,after=0,limit=0)
        with self.assertRaises(ContractError):
            await a.start(request())
        with self.assertRaises(ContractError):
            await a.prompt(s)
        with self.assertRaises(ContractError):
            await a.close(h.Session("other","wrong"))
        await a.close(s);await a.close(s)
        self.assertTrue(c.closed)
        self.assertEqual(acp.cancelled_permission(),{"outcome":{"outcome":"cancelled"}})

    async def test_bad_start(self):
        for reply in (None,{"protocolVersion":True},{"protocolVersion":2}):
            a,c=self.adapter();c.replies["initialize"]=reply
            with self.assertRaises(ContractError):
                await a.start(request())
            await a.close()
        for reply in (None,{"sessionId":""},{"sessionId":"sid"},{"sessionId":"sid","configOptions":[1]},
                      {"sessionId":"sid","configOptions":[{"category":"model","type":"select","currentValue":"a"}]}):
            a,c=self.adapter();c.replies["session/new"]=reply
            with self.assertRaises(ContractError):
                await a.start(request())
            await a.close()
        a,c=self.adapter()
        with self.assertRaises(ContractError):
            await a.start(request(model="unknown"))
        await a.close()
        a,c=self.adapter()
        c.replies["session/set_config_option"]={"configOptions":c.options()}
        with self.assertRaises(ContractError):
            await a.start(request(model="model-b"))
        await a.close()
        a,c=self.adapter()
        with self.assertRaises(ContractError):
            await a.start(request(mode=h.Mode.EXTERNAL))
        for options in (None,[1],[{"options":[1]}]):
            a,c=self.adapter()
            option=c.options()[0];option["options"]=options
            c.replies["session/new"]={"sessionId":"sid","configOptions":[option]}
            with self.assertRaises(ContractError):
                await a.start(request(model="model-b"))
            await a.close()

    async def test_stop_reasons_and_bad_results(self):
        for stop in ("cancelled","max_tokens","max_turn_requests","refusal","unknown"):
            a,c=self.adapter(stop=stop)
            s=await a.start(request())
            if stop=="unknown":
                with self.assertRaises(ContractError):
                    await a.prompt(s)
            else:
                self.assertIsNone((await a.prompt(s)).payload)
            await a.close(s)
        a,c=self.adapter(output={"not":"schema"})
        s=await a.start(request())
        with self.assertRaises(ContractError):
            await a.prompt(s)
        await a.close(s)
        a,c=self.adapter();s=await a.start(request());c.replies["session/prompt"]=None
        with self.assertRaises(ContractError):
            await a.prompt(s)
        await a.close(s)

    async def test_cancellation_and_update_boundaries(self):
        a,c=self.adapter(stop="cancelled")
        s=await a.start(request())
        c.entered=asyncio.Event();c.wait=asyncio.Event()
        task=asyncio.create_task(a.prompt(s));await c.entered.wait()
        for update in (None,{"sessionId":"bad"},{"sessionId":"sid","update":None},
                       {"sessionId":"sid","update":{"sessionUpdate":""}},
                       {"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"image"}}},
                       {"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":1}}},
                       {"sessionId":"sid","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"x"*(1024*1024+1)}}},
                       {"sessionId":"sid","update":{"sessionUpdate":"config_option_update","configOptions":[{"id":"m","category":"model","type":"select","currentValue":"wrong"}]}}):
            with self.assertRaises(ContractError):
                a.update(update)
        await a.cancel(s);await a.cancel(s)
        c.wait.set()
        with self.assertRaisesRegex(ContractError,"invalid updates"):
            await task
        self.assertEqual(sum(method=="session/cancel" for method,_ in c.calls),1)
        await a.close(s)
        a,c=self.adapter()
        s=await a.start(request())
        c.entered=asyncio.Event();c.wait=asyncio.Event()
        task=asyncio.create_task(a.prompt(s));await c.entered.wait()
        await a.cancel(s);c.wait.set()
        with self.assertRaises(ContractError):
            await task
        await a.close(s)

    async def test_event_limit(self):
        a,c=self.adapter(stop="cancelled")
        s=await a.start(request());c.entered=asyncio.Event();c.wait=asyncio.Event()
        task=asyncio.create_task(a.prompt(s));await c.entered.wait()
        for _ in range(4096):
            a.update({"sessionId":"sid","update":{"sessionUpdate":"usage_update"}})
        with self.assertRaises(ContractError):
            a.update({"sessionId":"sid","update":{"sessionUpdate":"usage_update"}})
        c.wait.set()
        with self.assertRaisesRegex(ContractError,"invalid updates"):
            await task
        await a.close(s)

    async def test_clean_cancellation(self):
        a,c=self.adapter(stop="cancelled")
        s=await a.start(request())
        c.entered=asyncio.Event();c.wait=asyncio.Event()
        task=asyncio.create_task(a.prompt(s));await c.entered.wait()
        await a.cancel(s);await a.cancel(s);c.wait.set()
        self.assertEqual((await task).outcome,Outcome.CANCELLED)
        await a.close(s)

    async def test_close_failure_can_retry(self):
        a,c=self.adapter()
        s=await a.start(request())
        original=c.close
        async def fail():
            raise OSError("fixture")
        c.close=fail
        with self.assertRaises(OSError):
            await a.close(s)
        c.close=original
        await a.close(s)
        self.assertTrue(c.closed)

class AdditionalContractTests(unittest.TestCase):
    def test_path_and_session_validation(self):
        r=request()
        for paths in (["../escape"],["."],["A.py","a.py"],["C:/host/file"]):
            with self.assertRaises(ContractError):
                p.validate_payload(r,{**PAYLOAD,"changed_paths":paths})
        with self.assertRaises(ContractError):
            p.validate_payload(r,{**PAYLOAD,"summary":"x"*1048577})
        with self.assertRaises(ContractError):
            p.validate_payload(r,{"invalid":object()})
        result=h.Result(r.request_id,"sid",DIGEST,Outcome.COMPLETED,PAYLOAD)
        with self.assertRaises(ContractError):
            h.validate_result(r,h.Session("wrong","sid"),result)
        with self.assertRaises(ContractError):
            h.validate_result(r,h.Session(r.request_id,""),result)
        with self.assertRaises(ContractError):
            h.validate_result(r,h.Session(r.request_id,"sid"),None)
        with self.assertRaises(ContractError):
            life.Ledger(":memory:")
        with tempfile.TemporaryDirectory() as tmp:
            ledger=life.Ledger(Path(tmp)/"ledger.sqlite")
            ledger.create(r);ledger.transition(r.request_id,"created","starting")
            ledger.transition(r.request_id,"starting","running","sid")
            ledger.transition(r.request_id,"running","timed_out")
            ledger.transition(r.request_id,"timed_out","closed")
            self.assertEqual(ledger.get(r.request_id)["outcome"],"timed_out")

class ConformanceFixture:
    def __init__(self, reuse=False, fault=None):
        self.reuse=reuse;self.fault=fault;self.closed=False
    def capabilities(self):
        return capability()
    async def start(self,r):
        self.req=r
        return h.Session("wrong" if self.fault=="session" else r.request_id,"reused" if self.reuse else r.request_id)
    async def prompt(self,s):
        payload=REVIEW if self.req.role is Role.REVIEWER else PAYLOAD
        if self.fault=="failed":
            return h.Result(self.req.request_id,s.provider_session_id,self.req.snapshot,Outcome.FAILED,None)
        return h.Result(self.req.request_id,s.provider_session_id,self.req.snapshot,Outcome.COMPLETED,payload)
    def events(self,s,*,after,limit):
        if self.fault=="batch":
            return []
        if self.fault=="event":
            return (h.Event("bad",1,"test",""),)
        if self.fault=="infinite":
            return (h.Event(s.provider_session_id,after+1,"test",""),)
        return (h.Event(s.provider_session_id,1,"test",""),) if after==0 else ()
    async def cancel(self,s):
        pass
    async def close(self,s=None):
        self.closed=True

class ReusableConformanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_reusable_suite(self):
        from aet.harness_conformance import exercise_completed,exercise_independence
        r=request();review=request(request_id="review",role=Role.REVIEWER)
        result=await exercise_independence(ConformanceFixture,r,review)
        self.assertFalse(result["certified"])
        self.assertNotEqual(result["implementation"],result["review"])
        with self.assertRaises(ContractError):
            await exercise_independence(lambda: ConformanceFixture(reuse=True),r,review)
        with self.assertRaises(ContractError):
            await exercise_independence(ConformanceFixture,r,r)
        with self.assertRaises(ContractError):
            await exercise_completed(lambda: object(),r)
        for fault in ("session","failed","batch","event","infinite"):
            fixture=ConformanceFixture(fault=fault)
            with self.assertRaises(ContractError):
                await exercise_completed(lambda: fixture,r)
            self.assertTrue(fixture.closed)
