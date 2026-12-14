from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

last_token = ""

class MyHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        global last_token

        if self.path == "/":
            body = b"Onion service works"

        elif self.path == "/claim":
            body = last_token.encode("utf-8")

        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):

        global last_token

        if self.path == "/claim":
            length = int(self.headers.get("Content-Length", 0))
            last_token = self.rfile.read(length).decode("utf-8")

            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        else:
            self.send_response(404)
            self.end_headers()

onion_server = ThreadingHTTPServer(
    ("127.0.0.1", 8080), MyHandler
)

vpn_server = ThreadingHTTPServer(
    ("0.0.0.0", 8090), MyHandler
)

print("Onion HTTP server started on port 8080")
print("VPN claim server started on port 8090")

Thread(target=onion_server.serve_forever, daemon=True).start()

vpn_server.serve_forever()
