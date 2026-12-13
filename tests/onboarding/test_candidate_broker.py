import asyncio
import base64
from dataclasses import asdict,replace
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from aet import project,sandbox as sb,sandbox_policy as sp,sandbox_apply as ap,service_broker as br
from aet.harness import Role
from contracts import res
from test_sandbox import ProjectFixture,parse

class CandidateTests(ProjectFixture,unittest.TestCase):
    def test_validate_changes(self):
        baseline={"files":[{"path":"src/main.py","sha256":project.digest(b"old")}]}
        entry={"path":"src/main.py","operation":"replace","before_sha256":project.digest(b"old"),
               "after_sha256":project.digest(b"new"),"data":base64.b64encode(b"new").decode(),"executable":False}
        doc={"version":1,"base_snapshot":"sha256:"+"a"*64,"changes":[entry],"authorized":False,"provenance":"untrusted"}
        self.assertEqual(ap.validate_changes(doc,parse(),baseline),[("src/main.py",b"new",False)])
        for changes in ([{**entry,"path":"README.md"}],[{**entry,"path":"../x"}],
                        [{**entry,"before_sha256":"bad"}],[{**entry,"after_sha256":"bad"}],
                        [{**entry,"data":"%%%"}],[{**entry,"operation":"add"}],[{**entry,"operation":"unknown"}],
                        [entry,entry],[{**entry,"operation":"delete"}],[{**entry,"executable":1}]):
            with self.assertRaises(res.ContractError):ap.validate_changes({**doc,"changes":changes},parse(),baseline)
        with self.assertRaises(res.ContractError):ap.validate_changes({**doc,"authorized":True},parse(),baseline)
        with self.assertRaises(res.ContractError):ap.validate_changes({**doc,"changes":None},parse(),baseline)
        delete={**entry,"operation":"delete","after_sha256":None,"data":None}
        self.assertEqual(ap.validate_changes({**doc,"changes":[delete]},parse(),baseline),[("src/main.py",None,False)])

    def test_stage_and_reject_staleness(self):
        self.private_test_state()
        (self.root/"app/src").mkdir(parents=True)
        (self.root/"app/src/a.py").write_bytes(b"old")
        fixture=Path(__file__).resolve().parents[2]/"fixtures/res-v1/service-project"
        bundle=res.load_bundle(fixture)
        g=replace(parse(),files=("app/src/a.py","README.md"),writable=("app/src",))
        g=sp.effective(g,bundle,Role.IMPLEMENTER)
        state=sb.init_state(self.root,self.parent/"state")
        name="aet-"+"b"*32;run=state/name;run.mkdir()
        source=self.parent/"baseline";baseline=sp.snapshot(self.root,g,source)
        self.addCleanup(sb.remove_snapshot,source)
        data=b"new";entry={"path":"app/src/a.py","operation":"replace","before_sha256":project.digest(b"old"),
                            "after_sha256":project.digest(data),"data":base64.b64encode(data).decode(),"executable":False}
        doc={"version":1,"base_snapshot":baseline["sha256"],"changes":[entry],"authorized":False,"provenance":"untrusted"}
        raw=project.json_bytes(doc);digest="sha256:"+project.digest(raw)
        record={"name":name,"state":"closed","cleanup_confirmed":True,"outcome":"completed","role":"implementer",
                "project_root":str(self.root),"policy_sha256":"sha256:"+project.digest(project.json_bytes(bundle["policy"])),
                "snapshot":baseline["sha256"],"proposal_sha256":digest,
                "grant_sha256":"sha256:"+project.digest(project.json_bytes(asdict(g)))}
        sb.save(run/"run.json",record);sb.save(run/"proposal.json",doc)
        with patch("aet.sandbox_apply.project.load",return_value=bundle):
            self.assertFalse(ap.stage(self.root,state,g,name)["applied"])
            with self.assertRaises(res.ContractError):ap.stage(self.root,state,g,name,approved_digest="sha256:"+"0"*64,apply=True)
            (self.root/"app/src/a.py").write_bytes(b"stale")
            with self.assertRaises(res.ContractError):ap.stage(self.root,state,g,name)
            (self.root/"app/src/a.py").write_bytes(b"old")
            result=ap.stage(self.root,state,g,name,approved_digest=digest,apply=True)
            self.assertTrue(result["applied"])
            self.assertEqual((Path(result["candidate"])/"app/src/a.py").read_bytes(),data)
            self.assertEqual((self.root/"app/src/a.py").read_bytes(),b"old")
            with self.assertRaises(res.ContractError):ap.stage(self.root,state,g,name)

class BrokerTests(unittest.IsolatedAsyncioTestCase):
    async def test_budget_and_identity(self):
        route=br.Route("echo","http://127.0.0.1:8080/echo",1,1024,5)
        broker=br.Broker([route],20)
        params={"sessionId":"sid","route":"echo","text":"hello"}
        for bad in ({**params,"route":"other"},{**params,"sessionId":"other"},{**params,"url":"http://host"},
                    {**params,"text":"a"*1025}):
            with self.assertRaises(res.ContractError):await broker.call(bad,"sid")
        with patch("aet.service_broker.local_call",return_value={"text":"HELLO"}) as call:
            self.assertEqual(await broker.call(params,"sid"),{"text":"HELLO"})
            with self.assertRaises(res.ContractError):await broker.call(params,"sid")
            call.assert_awaited_once()
        broker.close()
        with self.assertRaises(res.ContractError):await broker.call(params,"sid")
        broker=br.Broker([route],20)
        with patch("aet.service_broker.local_call",side_effect=OSError):
            with self.assertRaises(OSError):await broker.call(params,"sid")
        self.assertTrue(broker.closed)
        with self.assertRaises(res.ContractError):br.Broker([route,route],20)
        for url in ("https://example.com/echo","http://10.0.0.1:8080/echo","http://localhost:8080/echo",
                    "http://127.0.0.1:8080/echo?secret=1","http://127.0.0.1:8080/../echo","http://127.0.0.1:bad/echo"):
            with self.assertRaises(res.ContractError):br.validate_route(replace(route,endpoint=url))
        with self.assertRaises(res.ContractError):br.validate_route(replace(route,kind="provider"))

    async def test_real_http_validation(self):
        from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
        import threading,time
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                mode=self.path
                payload=b'{"text":"ok"}'
                if mode=="/invalid":payload=b"not JSON"
                if mode=="/wrong":payload=b'{"extra":1}'
                if mode=="/empty":payload=b'{"text":""}'
                self.send_response(302 if mode=="/redirect" else 200)
                self.send_header("Content-Type","text/plain" if mode=="/type" else "application/json")
                if mode!="/missing":
                    self.send_header("Content-Length",str(999999 if mode=="/large" else len(payload)+5 if mode=="/short" else len(payload)))
                if mode=="/chunk":self.send_header("Transfer-Encoding","chunked")
                self.end_headers()
                self.wfile.write(payload)
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            route=br.Route("echo",f"http://127.0.0.1:{server.server_port}/ok",2,1024,3)
            self.assertEqual(await br.local_call(route,"hello",time.monotonic()+3),{"text":"ok"})
            for name in ("invalid","wrong","empty","redirect","type","missing","large","short","chunk"):
                with self.assertRaises(res.ContractError):
                    await br.local_call(replace(route,endpoint=f"http://127.0.0.1:{server.server_port}/{name}"),"hello",time.monotonic()+3)
            with patch("asyncio.to_thread") as worker:
                with self.assertRaises(res.ContractError):
                    await br.local_call(route, "hello", time.monotonic()-1)
                worker.assert_not_called()
            with patch("asyncio.to_thread", side_effect=asyncio.TimeoutError):
                with self.assertRaisesRegex(res.ContractError, "timed out"):
                    await br.local_call(route, "hello", time.monotonic()+3)
        finally:server.shutdown();server.server_close();thread.join(timeout=5)

    async def test_aggregate_reservation_and_session_binding(self):
        route=br.Route("echo","http://127.0.0.1:8080/echo",3,1024,5)
        other=replace(route,name="other")
        params={"sessionId":"sid","route":"echo","text":"hello"}
        broker=br.Broker([route,other],20,session_id="sid",max_calls=1,max_bytes=4096)
        with patch("aet.service_broker.local_call",return_value={"text":"OK"}) as call:
            with self.assertRaises(res.ContractError):await broker.call({**params,"sessionId":"other"},"other")
            await broker.call(params,"sid")
            with self.assertRaises(res.ContractError):await broker.call({**params,"route":"other"},"sid")
            call.assert_awaited_once()
        self.assertEqual(broker.reserved_bytes,2048)
        self.assertEqual(broker.audit,[{"route":"echo","attempt":1,"reserved_bytes":2048,"outcome":"completed"}])
        self.assertNotIn("hello",str(broker.audit))
        broker=br.Broker([route],20,max_bytes=2047)
        with self.assertRaises(res.ContractError):await broker.call(params,"sid")
        self.assertEqual(broker.reserved_bytes,0)

    async def test_explicit_zero_cost_authorization(self):
        from dataclasses import asdict
        import tempfile
        from pathlib import Path
        route=br.Route("echo","http://127.0.0.1:8080/echo",1,1024,5)
        grant={"version":1,"session_id":"sid","seconds":20,"max_calls":1,"max_bytes":2048,"max_cost_microusd":0,"routes":[asdict(route)]}
        encode=lambda g:json.dumps(g).encode()
        broker=br.authorized_broker(encode(grant))
        self.assertEqual(broker.session_id,"sid")
        for bad in ({**grant,"version":True},{**grant,"max_cost_microusd":1},{**grant,"routes":[]},
                    {**grant,"routes":[{}]},{**grant,"routes":[{**asdict(route),"kind":"provider"}]}):
            with self.assertRaises(res.ContractError):br.authorized_broker(encode(bad))
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp).resolve()
            root=parent/"project";root.mkdir()
            path=parent/"grant.json";path.write_bytes(encode(grant))
            self.assertEqual(br.load_authorized_broker(path,root).session_id,"sid")
            with self.assertRaises(res.ContractError):br.load_authorized_broker(root/"grant.json",root)
