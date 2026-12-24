"""Toy upstream: serves demo/sitio plus a few routes to exercise the proxy and the alert."""
import hashlib, os, sys, time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

SITE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sitio")
PORT, ALERTS = int(sys.argv[1]), sys.argv[2]  # ALERTS: where it drops whatever reaches /webhook

class H(SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=SITE, **k)

    def version_string(self):
        return "Toy/1.0"

    def end_headers(self):
        self.send_header("X-Powered-By", "Trapo")
        super().end_headers()

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/drip":  # 4 chunks, one every half second
            self.send_response(200)
            self.end_headers()
            for i in range(4):
                self.wfile.write(b"chunk %d\n" % i)
                self.wfile.flush()
                time.sleep(0.5)
        elif self.path == "/hung":  # accepts and never answers
            time.sleep(40)
        elif self.path == "/headers":  # whatever it received
            self.reply(200, "".join(f"{k.lower()}: {v}\n" for k, v in self.headers.items()).encode())
        elif self.path == "/credentials.json" and "session=1" in self.headers.get("Cookie", ""):
            self.reply(200, b"real, only with session")
        elif self.path == "/wp-login.php" and self.headers.get("Host") == "wp.example":
            self.reply(200, b"real WordPress")
        else:
            super().do_GET()

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/webhook":
            with open(ALERTS, "ab") as f:
                f.write(data + b"\n")
            self.reply(200, b"ok")
        elif self.path != "/eco":
            self.reply(404, b"nothing here")
        else:  # returns the hash of what it received
            self.reply(200, hashlib.sha256(data).hexdigest().encode())

ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
