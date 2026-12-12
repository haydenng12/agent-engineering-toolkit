"""Fixed trusted service process, no project source or credentials from host."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys

def main():
    s=json.loads(sys.argv[1])
    port=s["port"]
    base=Path("/tmp/service")
    base.mkdir(mode=0o700)
    kind=s["kind"]
    if kind=="postgres":
        pw=base/"password";pw.write_text(s["password"]);pw.chmod(0o600)
        subprocess.run(["initdb","-D",str(base/"data"),"-U","aet","--auth-local=trust",
                        "--auth-host=scram-sha-256","--pwfile",str(pw),"--no-locale"],check=True)
        pw.unlink()
        os.execvp("postgres",["postgres","-D",str(base/"data"),"-h","127.0.0.1","-p",str(port),
                              "-k",str(base),"-c","shared_buffers=16MB","-c","max_connections=12"])
    if kind=="redis":
        cfg=base/"redis.conf"
        cfg.write_text(f"bind 127.0.0.1\nport {port}\nrequirepass {s['password']}\nsave \"\"\nappendonly no\nmaxmemory 16mb\nmaxmemory-policy noeviction\n")
        cfg.chmod(0o600)
        os.execvp("redis-server",["redis-server",str(cfg)])
    if kind=="http-mock":
        routes={r["path"]:r for r in s["routes"]}
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                route=routes.get(self.path,{"status":404,"body":{"error":"not found"}})
                if self.path=="/health":route={"status":200,"body":{"ok":True}}
                data=json.dumps(route["body"]).encode()
                self.send_response(route["status"])
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)))
                self.end_headers();self.wfile.write(data)
            def log_message(self,*args):pass
        http.server.HTTPServer(("127.0.0.1",port),Handler).serve_forever()
    raise RuntimeError("Unsupported sidecar")
