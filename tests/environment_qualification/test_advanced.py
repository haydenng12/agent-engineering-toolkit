"""Actual service and browser qualification, explicit free runner only."""
import dataclasses
import json
import os
from pathlib import Path
import tempfile
import re
import threading
import unittest
from aet import environment as e,project,sandbox,sandbox_policy as sp
from contracts import res

ROOT=Path(__file__).resolve().parents[2]
IMAGE=os.environ["AET_ADV_TOOLCHAIN"]
def profile(image,argv,port,probe,bindings,memory=512,disk=256,pids=64):
    return {"image":image,"argv":argv,"port":port,"probe":probe,"bindings":bindings,
            "resources":{"memory_mib":memory,"cpu_millicores":200,"pids":pids,"disk_mib":disk}}
def binding(variable,value):return {"variable":variable,"value":value}
def service(id,image,outputs,depends=()):
    return {"id":id,"adapter":"docker","depends_on":list(depends),"config":None,"image":image,
            "readiness":None,"lifecycle":"per-run","secret_refs":[],"bindings":[{"output":k,"environment_variable":v["variable"]} for k,v in outputs.items()]}
class Advanced(unittest.TestCase):
    def execute(self,profiles,services,code,stack=False):
        with tempfile.TemporaryDirectory() as tmp:
            parent=Path(tmp).resolve();root=parent/"project";root.mkdir();state=parent/"state"
            (root/"app").mkdir();(root/"app/check.py").write_text(code)
            registry=parent/"registry.json";registry.write_text(json.dumps({"version":1,"profiles":profiles}))
            bundle=res.load_bundle(ROOT/"fixtures/res-v1/service-project")
            def put(d,k,v):bundle[d][k]["value"]=v
            for k in ("runtimes","setup","migrations","seed","secrets"):put("environment",k,[])
            files=["app/check.py"]
            if stack:
                doc={"services":{s["id"]:{"image":s["image"],"x-aet-adapter":"docker","x-aet-bindings":s["bindings"],"depends_on":s["depends_on"]} for s in services}}
                (root/"app/stack.json").write_text(json.dumps(doc));files.append("app/stack.json")
                declared=[{"id":"supabase","adapter":"supabase","depends_on":[],"config":"app/stack.json","image":None,"readiness":None,"lifecycle":"per-run","secret_refs":[],"bindings":[]}]
            else:declared=services
            put("environment","services",declared)
            put("policy","environment_allowlist",[b["environment_variable"] for s in services for b in s["bindings"]])
            put("policy","writable_paths",["app"])
            budget=bundle["policy"]["budgets"]["value"]
            budget.update(memory_mib=3072,cpu_millicores=3000,pids=384,disk_mib=1536,command_seconds=120,run_seconds=180)
            for check in bundle["verification"]["checks"]["value"]:
                check["runtime_ids"]=[];check["service_ids"]=[s["id"] for s in declared] if check["id"]=="integration" else []
                check["command"]={"argv":["python","check.py"] if check["id"]=="integration" else ["python","-c","pass"],"cwd":"app","timeout_seconds":100}
            project.initialize(root,{"bundle":bundle,"sources":{},"locations":[]},apply=True)
            grant=sp.parse(json.dumps({"version":1,"image":IMAGE,"runtime":"runc","roles":["implementer"],"files":files,"writable":["app"],
                "seconds":180,"cleanup_seconds":30,"memory_mib":3072,"cpu_millicores":3000,"pids":384,"disk_mib":1536,"log_mib":4}).encode())
            try:
                plan=e.plan(root,grant,"full","sidecars",registry)
                traces={};lock=threading.Lock()
                def capture(label,data):
                    with lock:
                        traces[label]=(traces.get(label,b"")+data)[-8192:]
                result=e.run(root,state,grant,"full",plan["plan_sha256"],"sidecars",registry,diagnostic_sink=capture)
                if not result["clean"]:
                    for label,raw in traces.items():
                        message=raw.decode("utf-8","replace")
                        message=re.sub(r"[0-9a-f]{48,64}","[ephemeral-redacted]",message)
                        message=re.sub(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+","[jwt-redacted]",message)
                        print("Synthetic diagnostic",label,message,flush=True)
                print("Advanced qualification:",json.dumps(result),flush=True)
                self.assertTrue(result["clean"],result)
            finally:
                if state.exists():self.assertTrue(all(x["cleanup_confirmed"] for x in sandbox.recover(root,state,apply=True)["runs"]))
    def test_mysql(self):
        image=os.environ["AET_ADV_MYSQL"]
        b={"password":binding("MYSQL_PASSWORD","{password}")}
        p=profile(image,["/bin/sh","/opt/aet/start.sh","{port}","{password}"],13306,{"kind":"tcp","path":None},b,memory=768,disk=512)
        self.execute([p],[service("mysql",image,b)],"""import os,pymysql,time
for i in range(30):
    try:
        conn=pymysql.connect(host='127.0.0.1',port=13306,user='aet',password=os.environ['MYSQL_PASSWORD'])
        break
    except pymysql.MySQLError:time.sleep(1)
else:raise AssertionError('MySQL login failed')
with conn:
    with conn.cursor() as c:
        c.execute('CREATE DATABASE fixture');c.execute('USE fixture');c.execute('CREATE TABLE items(n integer)');c.execute('INSERT INTO items VALUES(42)');c.execute('SELECT n FROM items');assert c.fetchone()==(42,)
""")
    def test_mongo(self):
        image=os.environ["AET_ADV_MONGO"];b={"connection-url":binding("MONGO_URL","mongodb://aet:{password}@127.0.0.1:{port}/admin")}
        p=profile(image,["/bin/sh","/opt/aet/start.sh","{port}","{password}"],17017,{"kind":"exec","path":None,"argv":["/bin/sh","-c","test -f /tmp/mongo-initialized && exec mongosh --quiet --host 127.0.0.1 --port \"$1\" -u aet -p \"$2\" --authenticationDatabase admin --eval \"if (!db.adminCommand('ping').ok) quit(1)\"","probe","{port}","{password}"]},b,memory=768,disk=512,pids=128)
        p["resources"]["cpu_millicores"]=500
        self.execute([p],[service("mongo",image,b)],"""import os,time,pymongo
for i in range(30):
    try:
        client=pymongo.MongoClient(os.environ['MONGO_URL'],serverSelectionTimeoutMS=1000);client.admin.command('ping');break
    except pymongo.errors.PyMongoError:time.sleep(1)
else:raise AssertionError('Mongo login failed')
assert client.fixture.items.count_documents({})==0
client.fixture.items.insert_one({'n':42});assert client.fixture.items.find_one()['n']==42
client.close()
""")
    def test_object_storage(self):
        image=os.environ["AET_ADV_OBJECTS"];b={"url":binding("S3_URL","http://127.0.0.1:{port}"),"password":binding("S3_SECRET","{password}")}
        p=profile(image,["/bin/sh","/opt/aet/start.sh","{port}","{password}"],19000,{"kind":"tcp","path":None},b,memory=512,disk=256)
        self.execute([p],[service("objects",image,b)],"""import os,boto3
s=boto3.client('s3',endpoint_url=os.environ['S3_URL'],aws_access_key_id='aetuser',aws_secret_access_key=os.environ['S3_SECRET'],region_name='us-east-1')
import time
for _ in range(30):
    try:s.create_bucket(Bucket='fixture');break
    except Exception:time.sleep(1)
else:raise AssertionError('S3 startup failed')
s.put_object(Bucket='fixture',Key='test',Body=b'42');assert s.get_object(Bucket='fixture',Key='test')['Body'].read()==b'42'
""")
    def test_browser(self):
        self.execute([],[], """import os
os.environ['PLAYWRIGHT_BROWSERS_PATH']='/opt/aet/browsers'
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser=p.chromium.launch(chromium_sandbox=False,args=['--disable-dev-shm-usage'])
    page=browser.new_page()
    page.set_content('<button onclick="this.textContent=42">click</button>')
    page.get_by_role('button').click()
    assert page.get_by_role('button').inner_text()=='42'
    browser.close()
""")
    def test_supabase_auth_rest_core(self):
        db=os.environ["AET_ADV_SUPABASE_DB"];auth=os.environ["AET_ADV_AUTH"];rest=os.environ["AET_ADV_REST"];gateway=os.environ["AET_ADV_GATEWAY"]
        dbb={"url":binding("DATABASE_URL","postgresql://postgres:{run_secret}@127.0.0.1:{port}/postgres")}
        ab={"url":binding("AUTH_URL","http://127.0.0.1:{port}")}
        rb={"url":binding("REST_URL","http://127.0.0.1:{port}")}
        gb={"url":binding("SUPABASE_URL","http://127.0.0.1:{port}"),"anon-key":binding("SUPABASE_ANON_KEY","{anon_key}")}
        import subprocess
        config=json.loads(subprocess.check_output(["docker","image","inspect",rest]))[0]["Config"]
        executable=(config.get("Entrypoint") or config.get("Cmd") or ["/bin/postgrest"])[0]
        if not executable.startswith("/"):executable="/bin/"+executable
        rest_profile=profile(rest,[executable],13000,{"kind":"http","path":"/"},rb,256,64)
        rest_profile["environment"]={"PGRST_DB_URI":"postgres://authenticator:{run_secret}@127.0.0.1:15432/postgres","PGRST_DB_SCHEMAS":"public","PGRST_DB_ANON_ROLE":"anon","PGRST_JWT_SECRET":"{run_secret}","PGRST_SERVER_HOST":"127.0.0.1","PGRST_SERVER_PORT":"{port}"}
        profiles=[profile(db,["/bin/sh","/opt/aet/start.sh","{port}","{run_secret}"],15432,{"kind":"tcp","path":None},dbb,256,192),
                  profile(auth,["/bin/sh","/opt/aet/start.sh","{port}","{run_secret}"],19999,{"kind":"http","path":"/health"},ab,256,64),
                  rest_profile,
                  profile(gateway,["/usr/local/bin/python","/opt/aet/gateway.py","{port}"],18000,{"kind":"http","path":"/health"},gb,128,64)]
        self.execute(profiles,[service("db",db,dbb),service("auth",auth,ab,["db"]),service("rest",rest,rb,["db"]),service("gateway",gateway,gb,["auth","rest"])],"""import os,json,urllib.request
url=os.environ['SUPABASE_URL'];key=os.environ['SUPABASE_ANON_KEY']
def req(path,data=None,token=key):
    r=urllib.request.Request(url+path,data=None if data is None else json.dumps(data).encode(),headers={'Authorization':'Bearer '+token,'apikey':key,'Content-Type':'application/json'})
    with urllib.request.urlopen(r,timeout=10) as response:return json.load(response)
u=req('/auth/v1/signup',{'email':'fixture@example.invalid','password':'test-password-123'})
assert u.get('access_token'),u
assert req('/auth/v1/user',token=u['access_token'])['email']=='fixture@example.invalid'
assert 'swagger' in req('/rest/v1/')
assert req('/rest/v1/notes')==[]
# PostgREST defaults to a minimal response for inserts.
body={'owner':u['user']['id'],'body':'private'}
r=urllib.request.Request(url+'/rest/v1/notes',data=json.dumps(body).encode(),headers={'Authorization':'Bearer '+u['access_token'],'apikey':key,'Content-Type':'application/json','Prefer':'return=representation'})
with urllib.request.urlopen(r,timeout=10) as response:assert json.load(response)[0]['body']=='private'
assert req('/rest/v1/notes',token=u['access_token'])[0]['body']=='private'
v=req('/auth/v1/signup',{'email':'other@example.invalid','password':'test-password-123'})
assert req('/rest/v1/notes',token=v['access_token'])==[]
""",stack=True)
