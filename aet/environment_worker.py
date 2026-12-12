"""Worker source embedded by trusted controller; runs ONLY inside approved image.

All services are disposable processes in the sandbox's own loopback namespace.
The sandbox watchdog owns final teardown, including descendants of test code.
"""
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import sqlite3
from contextlib import closing
import subprocess
import sys
import threading
import time

def main(raw):
    spec=json.loads(raw)
    root=Path("/workspace")
    base=Path("/tmp/aet-env")
    base.mkdir(mode=0o700)
    env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":"/tmp","TMPDIR":"/tmp",
         "LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1","PIP_DISABLE_PIP_VERSION_CHECK":"1",
         "PIP_NO_INDEX":"1","NPM_CONFIG_OFFLINE":"true"}
    deadline=time.monotonic()+spec["seconds"]
    children=[]
    servers=[]
    def remaining(cap):
        left=min(cap,deadline-time.monotonic())
        if left<=0:raise TimeoutError("Environment deadline")
        return left
    def command(argv,cwd=root,cap=30,extra=None,capture=False):
        # No host environment or shell. Output is bounded by outer supervisor.
        p=subprocess.Popen(argv,cwd=cwd,env={**env,**(extra or {})},
                           stdin=subprocess.DEVNULL,stdout=subprocess.PIPE if capture else sys.stderr,
                           stderr=sys.stderr,start_new_session=True)
        try:
            data,_=p.communicate(timeout=remaining(cap))
            if p.returncode:raise RuntimeError("Environment command failed")
            if capture and len(data)>4096:raise RuntimeError("Tool version output excessive")
            return data.decode().strip() if capture else None
        finally:
            # Clean descendants that survive the parent command, even on success.
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            p.wait(timeout=2)
    def launch(argv,extra=None):
        p=subprocess.Popen(argv,env={**env,**(extra or {})},cwd=base,
                           stdin=subprocess.DEVNULL,stdout=sys.stderr,stderr=sys.stderr,start_new_session=True)
        children.append(p)
        return p
    def ready(p,argv,expected,extra=None):
        until=time.monotonic()+remaining(30)
        while time.monotonic()<until:
            if p is not None and p.poll() is not None:raise RuntimeError("Service exited before readiness")
            try:
                if command(argv,base,cap=min(2,max(.1,until-time.monotonic())),extra=extra,capture=True)==expected:return
            except (RuntimeError,subprocess.TimeoutExpired):pass
            time.sleep(.15)
        raise RuntimeError("Service readiness timeout")
    def bind(service,output,value):
        for b in service["bindings"]:
            if b["output"]==output:env[b["environment_variable"]]=value
    try:
        for entry in spec["source"]:
            if hashlib.sha256((Path("/input")/entry["path"]).read_bytes()).hexdigest()!=entry["sha256"]:
                raise RuntimeError("Approved source bytes changed")
        for runtime in spec["runtimes"]:
            manager=runtime["manager"]
            lock=root/runtime["lockfile"]
            cwd=lock.parent
            if manager=="pip":
                if command([sys.executable,"--version"],capture=True)!="Python "+runtime["runtime_version"]:
                    raise RuntimeError("Python version mismatch")
                version=command([sys.executable,"-I","-m","pip","--version"],capture=True)
                if not version.startswith("pip "+runtime["manager_version"]+" "):raise RuntimeError("pip version mismatch")
                venv=base/"venv"
                command([sys.executable,"-I","-m","venv","--without-pip",str(venv)])
                command([sys.executable,"-I","-m","pip","--isolated","--python",str(venv),"install","--no-index",
                         "--find-links","/opt/aet/wheels","--only-binary=:all:","--require-hashes","-r",lock.name],cwd,cap=spec["seconds"])
                env["PATH"]=str(venv/"bin")+":"+env["PATH"]
            elif manager=="npm":
                npm=["/usr/local/bin/node","/usr/local/lib/node_modules/npm/bin/npm-cli.js"]
                if command(["/usr/local/bin/node","--version"],capture=True)!="v"+runtime["runtime_version"] or command([*npm,"--version"],capture=True)!=runtime["manager_version"]:
                    raise RuntimeError("Node/npm version mismatch")
                cache=base/"npm-cache"
                if Path("/opt/aet/npm-cache").is_dir():shutil.copytree("/opt/aet/npm-cache",cache)
                command([*npm,"ci","--offline","--ignore-scripts","--no-audit","--no-fund","--cache",str(cache)],
                        cwd,cap=spec["seconds"])
            elif manager in ("pnpm","yarn-classic","yarn-modern"):
                node="/usr/local/bin/node"
                if command([node,"--version"],capture=True)!="v"+runtime["runtime_version"]:
                    raise RuntimeError("Node version mismatch")
                tool={"pnpm":"/opt/aet/managers/pnpm/bin/pnpm.cjs",
                      "yarn-classic":"/opt/aet/managers/yarn/bin/yarn.js",
                      "yarn-modern":"/opt/aet/managers/@yarnpkg/cli-dist/bin/yarn.js"}[manager]
                if command([node,tool,"--version"],capture=True)!=runtime["manager_version"]:
                    raise RuntimeError("Manager version mismatch")
                cache=base/manager
                if Path("/opt/aet/"+manager+"-cache").is_dir():
                    shutil.copytree("/opt/aet/"+manager+"-cache",cache)
                else:cache.mkdir()
                args={"pnpm":["install","--offline","--frozen-lockfile","--ignore-scripts","--store-dir",str(cache)],
                      "yarn-classic":["install","--offline","--frozen-lockfile","--ignore-scripts","--non-interactive","--cache-folder",str(cache)],
                      "yarn-modern":["install","--immutable","--mode=skip-build"]}[manager]
                extra={"YARN_ENABLE_NETWORK":"0","YARN_ENABLE_SCRIPTS":"0","YARN_ENABLE_GLOBAL_CACHE":"0",
                       "YARN_CACHE_FOLDER":str(cache)}
                command([node,tool,*args],cwd,cap=spec["seconds"],extra=extra)
            elif manager in ("uv","poetry"):
                if command([sys.executable,"--version"],capture=True)!="Python "+runtime["runtime_version"]:
                    raise RuntimeError("Python version mismatch")
                tool="/usr/local/bin/"+manager
                observed=command([tool,"--version"],capture=True)
                if observed not in (manager+" "+runtime["manager_version"],"Poetry (version "+runtime["manager_version"]+")") and not observed.startswith(manager+" "+runtime["manager_version"]+" "):
                    raise RuntimeError("Manager version mismatch")
                extra={"UV_OFFLINE":"1","UV_PYTHON_DOWNLOADS":"never","UV_CACHE_DIR":str(base/"uv-cache"),
                       "POETRY_VIRTUALENVS_IN_PROJECT":"true","POETRY_NO_INTERACTION":"1","POETRY_CACHE_DIR":str(base/"poetry-cache")}
                for name in ("uv","poetry"):
                    source=Path("/opt/aet/"+name+"-cache")
                    if source.is_dir():shutil.copytree(source,base/(name+"-cache"))
                args=["sync","--locked","--offline","--no-install-project","--python",sys.executable] if manager=="uv" else ["sync","--no-root","--no-interaction"]
                if manager=="poetry":command([tool,"check","--lock"],cwd,cap=spec["seconds"],extra=extra)
                command([tool,*args],cwd,cap=spec["seconds"],extra=extra)
                env["PATH"]=str(cwd/".venv/bin")+":"+env["PATH"]
            else:raise RuntimeError("Unknown installer")
            if hashlib.sha256(lock.read_bytes()).hexdigest()!=runtime["lockfile_sha256"]:
                raise RuntimeError("Installer changed lockfile")
        external={s["id"]:s for s in spec.get("sidecar_connections",[])}
        for index,s in enumerate(spec["services"]):
            service=base/s["id"];service.mkdir(mode=0o700)
            kind=s["adapter"]
            port=16000+index
            if s["id"] in external:
                details=external[s["id"]]
                password=details["password"]
                if kind=="postgres":
                    ready(None,["psql","-h","127.0.0.1","-p",str(port),"-U","aet","-d","postgres","-Atc","SELECT 1"],"1",{"PGPASSWORD":password})
                    bind(s,"connection-url",f"postgresql://aet:{password}@127.0.0.1:{port}/postgres")
                elif kind=="redis":
                    ready(None,["redis-cli","-h","127.0.0.1","-p",str(port),"PING"],"PONG",{"REDISCLI_AUTH":password})
                    bind(s,"connection-url",f"redis://:{password}@127.0.0.1:{port}/0")
                elif kind=="docker":
                    import socket,urllib.request
                    profile=details["profile"]
                    port=details["port"]
                    until=time.monotonic()+remaining(30)
                    while True:
                        try:
                            if profile["probe"]["kind"]=="http":
                                with urllib.request.urlopen(f"http://127.0.0.1:{port}"+profile["probe"]["path"],timeout=remaining(2)) as reply:
                                    if reply.status!=200:raise OSError("Readiness response")
                            else:
                                with socket.create_connection(("127.0.0.1",port),timeout=remaining(2)):pass
                            break
                        except OSError:
                            if time.monotonic()>=until:raise
                            time.sleep(.15)
                    for b in s["bindings"]:
                        value=profile["bindings"][b["output"]]["value"].replace("{port}",str(port)).replace("{password}",password)
                        bind(s,b["output"],value)
                elif kind=="http-mock":
                    import urllib.request
                    until=time.monotonic()+remaining(30)
                    while True:
                        try:
                            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=remaining(2)) as reply:
                                if reply.status==200:break
                        except OSError:
                            if time.monotonic()>=until:raise
                            time.sleep(.15)
                    bind(s,"base-url",f"http://127.0.0.1:{port}")
            elif kind=="postgres":
                # Approved toolchain image provides these absolute binaries through PATH.
                password=secrets.token_hex(24)
                pw=service/"password";pw.write_text(password);pw.chmod(0o600)
                command(["initdb","-D",str(service/"data"),"-U","aet","--auth-local=trust",
                         "--auth-host=scram-sha-256","--pwfile",str(pw),"--no-locale"],base)
                pw.unlink()
                p=launch(["postgres","-D",str(service/"data"),"-h","127.0.0.1","-p",str(port),
                          "-k",str(service),"-c","shared_buffers=16MB","-c","max_connections=12"])
                credentials={"PGPASSWORD":password}
                ready(p,["psql","-h","127.0.0.1","-p",str(port),"-U","aet","-d","postgres","-Atc","SELECT 1"],"1",credentials)
                bind(s,"connection-url",f"postgresql://aet:{password}@127.0.0.1:{port}/postgres")
            elif kind=="redis":
                password=secrets.token_hex(24)
                cfg=service/"redis.conf"
                cfg.write_text(f"bind 127.0.0.1\nport {port}\nrequirepass {password}\nsave \"\"\nappendonly no\nmaxmemory 16mb\nmaxmemory-policy noeviction\n")
                cfg.chmod(0o600)
                p=launch(["redis-server",str(cfg)])
                ready(p,["redis-cli","-h","127.0.0.1","-p",str(port),"PING"],"PONG",{"REDISCLI_AUTH":password})
                bind(s,"connection-url",f"redis://:{password}@127.0.0.1:{port}/0")
            elif kind=="sqlite":
                db=service/"test.sqlite"
                with closing(sqlite3.connect(db)) as conn:
                    if conn.execute("SELECT 1").fetchone()!=(1,):raise RuntimeError("SQLite readiness")
                bind(s,"database-path",str(db))
            elif kind=="http-mock":
                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        data=b'{"ok":true}'
                        self.send_response(200 if self.path=="/health" else 404)
                        self.send_header("Content-Type","application/json")
                        self.send_header("Content-Length",str(len(data)))
                        self.end_headers();self.wfile.write(data)
                    def log_message(self,*args):pass
                server=http.server.HTTPServer(("127.0.0.1",port),Handler)
                servers.append(server)
                threading.Thread(target=server.serve_forever,daemon=True).start()
                import urllib.request
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=remaining(2)) as reply:
                    if reply.status!=200:raise RuntimeError("HTTP readiness")
                bind(s,"base-url",f"http://127.0.0.1:{port}")
            else:raise RuntimeError("Unknown service")
            if s["readiness"]:
                c=s["readiness"];command(c["argv"],root/c["cwd"],c["timeout_seconds"])
        for step in spec["steps"]:
            if any(p.poll() is not None for p in children):raise RuntimeError("Service died before command")
            c=step["command"];command(c["argv"],root/c["cwd"],c["timeout_seconds"])
            if any(p.poll() is not None for p in children):raise RuntimeError("Service died during command")
    finally:
        for server in servers:server.shutdown();server.server_close()
        for p in children:
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        for p in children:p.wait(timeout=2)
