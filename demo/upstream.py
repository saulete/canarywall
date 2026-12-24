"""Upstream de juguete: sirve demo/sitio y unas rutas para probar el proxy y el aviso."""
import hashlib, os, sys, time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

SITIO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sitio")
PUERTO, AVISOS = int(sys.argv[1]), sys.argv[2]  # AVISOS: donde deja lo que llega a /webhook

class H(SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=SITIO, **k)

    def version_string(self):
        return "Juguete/1.0"

    def end_headers(self):
        self.send_header("X-Powered-By", "Trapo")
        super().end_headers()

    def responde(self, estado, cuerpo):
        self.send_response(estado)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def do_GET(self):
        if self.path == "/goteo":  # 4 trozos, uno cada medio segundo
            self.send_response(200)
            self.end_headers()
            for i in range(4):
                self.wfile.write(b"trozo %d\n" % i)
                self.wfile.flush()
                time.sleep(0.5)
        elif self.path == "/colgado":  # acepta y no contesta
            time.sleep(40)
        elif self.path == "/cabeceras":  # lo que ha recibido
            self.responde(200, "".join(f"{k.lower()}: {v}\n" for k, v in self.headers.items()).encode())
        elif self.path == "/credentials.json" and "sesion=1" in self.headers.get("Cookie", ""):
            self.responde(200, b"real, solo con sesion")
        elif self.path == "/wp-login.php" and self.headers.get("Host") == "wp.example":
            self.responde(200, b"WordPress real")
        else:
            super().do_GET()

    def do_POST(self):
        datos = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/webhook":
            with open(AVISOS, "ab") as f:
                f.write(datos + b"\n")
            self.responde(200, b"ok")
        elif self.path != "/eco":
            self.responde(404, b"no hay nada")
        else:  # devuelve el hash de lo recibido
            self.responde(200, hashlib.sha256(datos).hexdigest().encode())

ThreadingHTTPServer(("127.0.0.1", PUERTO), H).serve_forever()
