from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl


class MyHandler(BaseHTTPRequestHandler):

    protocol_version = "HTTP/1.1"

    def do_GET(self):

        if self.path == "/":
            body = b"HTTPS server works"

            self.send_response(200)
            self.send_header("Alt-Svc", 'h3=":4433"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif self.path == "/proto":
            body = self.request_version.encode("ascii")

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):

        if self.path == "/hash":
            import hashlib

            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)

            result = hashlib.sha256(body).hexdigest().encode("ascii")

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        else:
            self.send_response(404)
            self.end_headers()


server = ThreadingHTTPServer(("0.0.0.0", 4433), MyHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("server.crt", "server.key")
context.set_alpn_protocols(["http/1.1"])

server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print("HTTPS TCP server started on port 4433", flush=True)

server.serve_forever()
