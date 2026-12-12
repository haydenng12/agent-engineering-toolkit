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
