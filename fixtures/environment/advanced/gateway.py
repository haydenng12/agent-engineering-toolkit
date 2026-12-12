import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import sys
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):self.forward()
    def do_POST(self):self.forward()
    def forward(self):
        if self.path=="/health":
            self.send_response(200);self.end_headers();return
        parts=self.path.split("/",3)
        if len(parts)!=4 or parts[2]!="v1" or parts[1] not in ("auth","rest"):
            self.send_error(404);return
        port=19999 if parts[1]=="auth" else 13000
        length=int(self.headers.get("Content-Length","0"))
        if not 0<=length<=65536:self.send_error(413);return
        headers={k:self.headers[k] for k in ("Authorization","Content-Type","Prefer","apikey") if k in self.headers}
        conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
        try:
            conn.request(self.command,"/"+parts[3],self.rfile.read(length),headers)
            reply=conn.getresponse()
            body=reply.read(1024*1024+1)
            if len(body)>1024*1024:self.send_error(502);return
            self.send_response(reply.status)
            self.send_header("Content-Type",reply.getheader("Content-Type","application/json"))
            self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        finally:conn.close()
    def log_message(self,*args):pass
ThreadingHTTPServer(("127.0.0.1",int(sys.argv[1])),Handler).serve_forever()
