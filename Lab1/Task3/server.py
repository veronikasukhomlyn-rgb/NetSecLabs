from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl
import json
import secrets
from http.cookies import SimpleCookie

sessions = {}


class MyHandler(BaseHTTPRequestHandler):

    def send_json(self, status, data, cookie=None):
        response = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))

        if cookie:
            self.send_header("Set-Cookie", cookie)

        self.end_headers()
        self.wfile.write(response)

    def do_GET(self):

        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"HTTPS server works")

        elif self.path == "/me":
            cookies = SimpleCookie(self.headers.get("Cookie", ""))

            if "session" not in cookies:
                self.send_json(401, {"error": "Unauthorized"})
                return

            session_id = cookies["session"].value

            if session_id not in sessions:
                self.send_json(401, {"error": "Unauthorized"})
                return

            self.send_json(200, {
                "user": sessions[session_id]
            })

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):

        if self.path != "/login":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            data = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Bad JSON"})
            return

        if not isinstance(data, dict):
            self.send_json(400, {"error": "Bad JSON"})
            return

        user = data.get("user")
        password = data.get("password")

        if not isinstance(user, str) or not isinstance(password, str):
            self.send_json(400, {"error": "Invalid data"})
            return

        if password != "netsec":
            self.send_json(401, {"error": "Wrong password"})
            return

        session_id = secrets.token_hex(16)
        sessions[session_id] = user

        cookie = (
            f"session={session_id}; "
            "Secure; HttpOnly; Path=/"
        )

        self.send_json(200, {"message": "Login successful"}, cookie)

server = HTTPServer(("0.0.0.0", 8443), MyHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("server.crt", "server.key")

server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print("HTTPS server started on port 8443")
server.serve_forever()
