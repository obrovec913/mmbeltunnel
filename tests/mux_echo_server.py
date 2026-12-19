import hashlib, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIG = b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(262144))
BIG_SHA = hashlib.sha256(BIG).hexdigest()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, data, ctype="application/octet-stream"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        view = memoryview(data)
        off = 0
        while off < len(data):
            self.wfile.write(view[off:off + 65536])
            off += 65536

    def do_GET(self):
        if self.path.startswith("/bigsha"):
            self._send(BIG_SHA.encode(), "text/plain")
        elif self.path.startswith("/big"):
            self._send(BIG)
        elif self.path.startswith("/slow"):
            time.sleep(0.4)
            self._send(b"slow-ok", "text/plain")
        else:
            self._send(b"hello-echo\n", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        h = hashlib.sha256()
        left = n
        while left > 0:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
        self._send(f"{n}:{h.hexdigest()}".encode(), "text/plain")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 17004
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
