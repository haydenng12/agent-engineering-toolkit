"""Standard-library mock worker, embedded in both sandbox topologies."""
import http.server
import json
import time

def make_mock(port,routes):
    table={(r["method"],r["path"]):r["responses"] for r in routes}
    counters={}
    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(2)
        def handle_route(self):
            if self.headers.get("Transfer-Encoding"):
                self.send_error(400);return
            try:length=int(self.headers.get("Content-Length","0"))
            except ValueError:self.send_error(400);return
            if not 0<=length<=65536:self.send_error(413);return
            if len(self.rfile.read(length))!=length:self.send_error(400);return
            key=(self.command,self.path)
            if key==("GET","/health"):
                reply={"status":200,"body":{"ok":True},"delay_ms":0}
            elif key in table:
                index=counters.get(key,0)
                replies=table[key]
                reply=replies[min(index,len(replies)-1)]
                counters[key]=min(index+1,len(replies)-1)
            else:reply={"status":404,"body":{"error":"not found"},"delay_ms":0}
            time.sleep(reply["delay_ms"]/1000)
            data=json.dumps(reply["body"],ensure_ascii=True).encode()
            self.send_response(reply["status"])
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET=do_POST=do_PUT=do_PATCH=do_DELETE=handle_route
        def log_message(self,*args):pass
    return http.server.HTTPServer(("127.0.0.1",port),Handler)
