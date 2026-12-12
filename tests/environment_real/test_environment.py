"""Actual Docker workload: offline install, four services, migration, seed, checks."""
import concurrent.futures
import copy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from aet import environment as e,project,sandbox_policy as sp,sandbox
from contracts import res

ROOT=Path(__file__).resolve().parents[2]
IMAGE=os.environ.get("AET_ENVIRONMENT_TEST_IMAGE","")
CODE=r"""
import os,sqlite3,subprocess,urllib.request,json,socket
from urllib.parse import urlsplit
def pg(sql):
    return subprocess.check_output(["psql",os.environ["DATABASE_URL"],"-Atc",sql],text=True).strip()
def redis(*args):
    u=urlsplit(os.environ["REDIS_URL"])
    return subprocess.check_output(["redis-cli","-h",u.hostname,"-p",str(u.port),*args],env={**os.environ,"REDISCLI_AUTH":u.password},text=True).strip()
mode=__import__("sys").argv[1]
if mode=="setup":
    import fixture_dep
    assert fixture_dep.VALUE==42
    assert subprocess.check_output(["node","-e","console.log(require('fixture-node'))"],text=True).strip()=="42"
    assert set(n for _,n in socket.if_nameindex())=={"lo"}
    assert not os.path.exists("/var/run/docker.sock")
elif mode=="migrate":
    assert pg("SELECT to_regclass('public.items') IS NULL")=="t"
    pg("CREATE TABLE items (n integer)")
    with sqlite3.connect(os.environ["SQLITE_PATH"]) as db: db.execute("CREATE TABLE items(n integer)")
elif mode=="seed":
    pg("INSERT INTO items VALUES (42)")
    with sqlite3.connect(os.environ["SQLITE_PATH"]) as db: db.execute("INSERT INTO items VALUES (42)")
    assert redis("SET","item","42")=="OK"
elif mode=="check":
    assert pg("SELECT n FROM items")=="42"
    with sqlite3.connect(os.environ["SQLITE_PATH"]) as db: assert db.execute("SELECT n FROM items").fetchone()==(42,)
    assert redis("GET","item")=="42"
    with urllib.request.urlopen(os.environ["HTTP_MOCK_URL"]+"/health",timeout=2) as reply: assert json.load(reply)=={"ok":True}
else:raise RuntimeError(mode)
"""
class RealEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.assertRegex(IMAGE,r"^sha256:[a-f0-9]{64}$")
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.parent=Path(t.name).resolve()
        self.root=self.parent/"project";self.root.mkdir()
        self.state=self.parent/"state"
        (self.root/"app").mkdir()
        (self.root/"app/task.py").write_text(CODE)
        wheel=ROOT/"fixtures/environment/fixture_dep-1.0.0-py3-none-any.whl"
        sha=hashlib.sha256(wheel.read_bytes()).hexdigest()
        (self.root/"app/requirements.lock").write_text("fixture-dep==1.0.0 --hash=sha256:"+sha+"\n")
        vendor=self.root/"app/vendor/fixture-node"
        vendor.mkdir(parents=True)
        (vendor/"package.json").write_text(json.dumps({"name":"fixture-node","version":"1.0.0","main":"index.js"}))
        (vendor/"index.js").write_text("module.exports = 42;")
        package={"name":"fixture-app","version":"1.0.0","private":True,"dependencies":{"fixture-node":"file:vendor/fixture-node"}}
        (self.root/"app/package.json").write_text(json.dumps(package))
        (self.root/"app/package-lock.json").write_text(json.dumps({"name":"fixture-app","version":"1.0.0","lockfileVersion":3,"requires":True,
            "packages":{"":{"name":"fixture-app","version":"1.0.0","dependencies":package["dependencies"]},
                        "node_modules/fixture-node":{"resolved":"vendor/fixture-node","link":True},
                        "vendor/fixture-node":{"version":"1.0.0"}}}))
        bundle=res.load_bundle(ROOT/"fixtures/res-v1/service-project")
        def setv(d,k,v):bundle[d][k]["value"]=v
        setv("environment","runtimes",[
            {"id":"python","kind":"python","version":"3.12.10","package_manager":{"name":"pip","version":"25.1.1","lockfile":"app/requirements.lock"}},
            {"id":"node","kind":"node","version":"22.14.0","package_manager":{"name":"npm","version":"10.9.2","lockfile":"app/package-lock.json"}}])
        services=[]
        for sid,kind,output,key in (("db","postgres","connection-url","DATABASE_URL"),("cache","redis","connection-url","REDIS_URL"),
                                    ("sqlite","sqlite","database-path","SQLITE_PATH"),("mock","http-mock","base-url","HTTP_MOCK_URL")):
            services.append({"id":sid,"adapter":kind,"depends_on":[] if sid=="db" else ["db"],"config":None,"image":None,
                             "readiness":None,"lifecycle":"per-run","secret_refs":[],"bindings":[{"output":output,"environment_variable":key}]})
        setv("environment","services",services)
        def cmd(stage):return {"argv":["python","task.py",stage],"cwd":"app","timeout_seconds":45}
        setv("environment","setup",[cmd("setup")])
        setv("environment","migrations",[cmd("migrate")])
        setv("environment","seed",[cmd("seed")])
        for c in bundle["verification"]["checks"]["value"]:
            c["command"]=cmd("check" if c["id"]=="integration" else "setup")
            c["runtime_ids"]=["python","node"]
            c["service_ids"]=[s["id"] for s in services] if c["id"]=="integration" else []
        setv("policy","environment_allowlist",[b["environment_variable"] for s in services for b in s["bindings"]])
        setv("policy","writable_paths",["app"])
        project.initialize(self.root,{"bundle":bundle,"sources":{},"locations":[]},apply=True)
        self.grant=sp.parse(json.dumps({"version":1,"image":IMAGE,"runtime":"runc","roles":["implementer"],
            "files":["app/task.py","app/requirements.lock","app/package.json","app/package-lock.json","app/vendor/fixture-node/package.json","app/vendor/fixture-node/index.js"],"writable":["app"],
            "seconds":120,"cleanup_seconds":15,"memory_mib":1024,"cpu_millicores":1500,"pids":192,"disk_mib":512,"log_mib":4}).encode())
        self.addCleanup(self.recover)
    def recover(self):
        if self.state.exists():
            self.assertTrue(all(x["cleanup_confirmed"] for x in sandbox.recover(self.root,self.state,apply=True)["runs"]))
    def run_env(self,mode,topology="local"):
        spec=e.plan(self.root,self.grant,mode,topology)
        result=e.run(self.root,self.state,self.grant,mode,spec["plan_sha256"],topology)
        print("Environment observation:",json.dumps(result),flush=True)
        self.assertTrue(result["workload"]["cleanup_confirmed"])
        from aet.environment_contract import validate_lock
        locked=json.loads((self.state/result["workload"]["name"]/"environment-lock.json").read_bytes())
        self.assertEqual(validate_lock(locked)["lock_sha256"],result["environment_lock_sha256"])
        if result["clean"]:self.assertTrue(result["identity_observed"])
        return result
    def test_full_fresh_twice(self):
        for _ in range(2):
            self.assertTrue(self.run_env("full")["clean"])
        self.assertFalse((self.root/"app/node_modules").exists())
        self.assertFalse((self.root/"app/test.sqlite").exists())
    def test_sidecar_topology(self):
        result=self.run_env("full","sidecars")
        self.assertTrue(result["clean"],result)
        self.assertEqual(len(result["workload"]["sidecars"]),3)
        backend=sandbox.Docker(self.state)
        for name in result["workload"]["sidecars"]:
            with self.assertRaises(res.ContractError):backend.inspect(name)
    def test_concurrent_sidecar_runs(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:self.run_env("full","sidecars"),range(2)))
        self.assertTrue(all(r["clean"] for r in results),results)
        self.assertNotEqual(results[0]["workload"]["name"],results[1]["workload"]["name"])
    def test_quick_no_services(self):
        self.assertEqual(e.plan(self.root,self.grant,"quick")["services"],[])
        self.assertTrue(self.run_env("quick")["clean"])
    def test_migration_failure_stops_and_cleans(self):
        task=self.root/"app/task.py"
        task.write_text(CODE.replace('elif mode=="migrate":','elif mode=="migrate":\n    raise RuntimeError("migration failure fixture")'))
        self.assertFalse(self.run_env("full")["clean"])
        task.write_text(CODE)
        self.assertTrue(self.run_env("full")["clean"])
    def test_wrong_dependency_hash_fails(self):
        (self.root/"app/requirements.lock").write_text("fixture-dep==1.0.0 --hash=sha256:"+"0"*64+"\n")
        self.assertFalse(self.run_env("full")["clean"])

    def test_other_offline_managers(self):
        import base64
        import dataclasses
        import subprocess
        from unittest.mock import patch
        for key,name,version,lock in (("pnpm","pnpm","9.15.9","pnpm-lock.yaml"),
            ("yarn-classic","yarn","1.22.22","yarn.lock"),("yarn-modern","yarn","4.6.0","yarn.lock"),
            ("uv","uv","0.7.22","uv.lock"),("poetry","poetry","2.1.3","poetry.lock")):
            with self.subTest(manager=key):
                # The only non-AET Docker invocation generates known synthetic lockfiles
                # from the approved CI fixture image, without mounts or network.
                raw=subprocess.check_output(["docker","run","--rm","--network=none","--user","65532:65532",
                    "--cap-drop=ALL","--security-opt=no-new-privileges","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=256m,uid=65532,gid=65532",
                    "--entrypoint","/usr/local/bin/python",IMAGE,"/opt/aet/manager_fixture.py",key],timeout=90)
                files=json.loads(raw)
                location=self.root/"app"/key
                location.mkdir()
                for path,data in files.items():
                    target=location/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(base64.b64decode(data))
                bundle=project.load(self.root)
                kind="node" if key in ("pnpm","yarn-classic","yarn-modern") else "python"
                bundle["environment"]["runtimes"]["value"]=[{"id":kind,"kind":kind,"version":"22.14.0" if kind=="node" else "3.12.10",
                    "package_manager":{"name":name,"version":version,"lockfile":f"app/{key}/{lock}"}}]
                bundle["environment"]["setup"]["value"]=[]
                bundle["environment"]["services"]["value"]=[]
                for check in bundle["verification"]["checks"]["value"]:
                    check["runtime_ids"]=[kind];check["service_ids"]=[]
                    check["command"]={"cwd":f"app/{key}","timeout_seconds":30,
                        "argv":["node","-e","if(require('fixture-local')!==42)process.exit(1)"] if kind=="node" else ["python","-c","import fixture_dep;assert fixture_dep.VALUE==42"]}
                grant=dataclasses.replace(self.grant,files=tuple(f"app/{key}/{p}" for p in files),writable=(f"app/{key}",))
                with patch("aet.environment.project.load",return_value=bundle):
                    spec=e.plan(self.root,grant,"quick")
                    result=e.run(self.root,self.state,grant,"quick",spec["plan_sha256"])
                    print("Manager observation",key,json.dumps(result),flush=True)
                    self.assertTrue(result["clean"],result)

    def test_real_compose_distinct_image_and_mock(self):
        import dataclasses
        from unittest.mock import patch
        image=os.environ["AET_ENVIRONMENT_SERVICE_IMAGE"]
        self.assertNotEqual(image,IMAGE)
        registry=self.parent/"registry.json"
        registry.write_text(json.dumps({"version":1,"profiles":[{"image":image,
           "argv":["/usr/local/bin/python","-I","-S","-m","http.server","{port}","--bind","127.0.0.1","--directory","/opt"],
           "port":18080,"probe":{"kind":"http","path":"/"},"bindings":{"base-url":{"variable":"SERVICE_URL","value":"http://127.0.0.1:{port}"}},
           "resources":{"memory_mib":128,"cpu_millicores":200,"pids":24,"disk_mib":96}}]}))
        (self.root/"app/mock.json").write_text(json.dumps({"routes":[{"path":"/unavailable","responses":[{"status":503,"body":{"error":"offline"}},{"status":200,"body":{"ok":True},"delay_ms":10}]}]}))
        (self.root/"app/compose.json").write_text(json.dumps({"services":{
           "mock":{"image":IMAGE,"x-aet-adapter":"http-mock","x-aet-config":"app/mock.json","x-aet-bindings":[{"output":"base-url","environment_variable":"HTTP_MOCK_URL"}]},
           "web":{"image":image,"x-aet-adapter":"docker","depends_on":["mock"],"x-aet-bindings":[{"output":"base-url","environment_variable":"SERVICE_URL"}]}}}))
        (self.root/"app/task.py").write_text("""import os,urllib.request,urllib.error,json
with urllib.request.urlopen(os.environ['SERVICE_URL']+'/marker.txt') as r: assert r.read()==b'independent image\\n'
try: urllib.request.urlopen(os.environ['HTTP_MOCK_URL']+'/unavailable')
except urllib.error.HTTPError as e: assert e.code==503 and json.load(e)=={'error':'offline'}
else: raise AssertionError('expected 503')
with urllib.request.urlopen(os.environ['HTTP_MOCK_URL']+'/unavailable') as r: assert json.load(r)=={'ok':True}
""")
        bundle=project.load(self.root)
        env=bundle["environment"]
        for k in ("runtimes","setup","migrations","seed"):env[k]["value"]=[]
        env["services"]["value"]=[{"id":"stack","adapter":"compose","depends_on":[],"config":"app/compose.json","image":None,
            "readiness":None,"lifecycle":"per-run","secret_refs":[],"bindings":[]}]
        bundle["policy"]["environment_allowlist"]["value"]=["SERVICE_URL","HTTP_MOCK_URL"]
        for c in bundle["verification"]["checks"]["value"]:
            c["command"]={"cwd":"app","argv":["python","task.py"] if c["id"]=="integration" else ["python","-c","pass"],"timeout_seconds":30};c["runtime_ids"]=[];c["service_ids"]=["stack"] if c["id"]=="integration" else []
        grant=dataclasses.replace(self.grant,files=("app/task.py","app/compose.json","app/mock.json"))
        with patch("aet.environment.project.load",return_value=bundle):
            spec=e.plan(self.root,grant,"full","sidecars",registry)
            result=e.run(self.root,self.state,grant,"full",spec["plan_sha256"],"sidecars",registry)
        self.assertTrue(result["clean"],result)

    def test_service_death_during_workload_is_not_success(self):
        import threading
        import time
        marker=threading.Event()
        task=self.root/"app/task.py"
        task.write_text(CODE+"\nif mode=='check':\n    print('fixture-ready-for-service-failure',flush=True)\n    __import__('time').sleep(4)\n")
        spec=e.plan(self.root,self.grant,"full","sidecars")
        def capture(label,data):
            if label=="workload" and b"fixture-ready-for-service-failure" in data:marker.set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(e.run,self.root,self.state,self.grant,"full",spec["plan_sha256"],"sidecars",diagnostic_sink=capture)
            self.assertTrue(marker.wait(90),"Workload did not reach service failure fixture")
            record=next(json.loads(p.read_bytes()) for p in self.state.glob("aet-*/run.json"))
            backend=sandbox.Docker(self.state)
            backend.require(["kill",record["sidecars"][-1]])
            result=future.result(timeout=45)
        self.assertFalse(result["clean"],result)
        self.assertTrue(result["workload"]["cleanup_confirmed"],result)
        self.assertEqual(result["workload"]["outcome"],"service_failed")
        for name in [record["name"],*record["sidecars"]]:
            with self.assertRaises(res.ContractError):backend.inspect(name)


    def test_icm_migrated_environment(self):
        from aet import icm
        before=e.plan(self.root,self.grant,"full","sidecars")
        m=icm.migration(self.root)
        icm.migration(self.root,apply=True,approved_digest=m["migration_sha256"])
        after=e.plan(self.root,self.grant,"full","sidecars")
        self.assertEqual(before,after)
        self.assertTrue(self.run_env("full","sidecars")["clean"])
