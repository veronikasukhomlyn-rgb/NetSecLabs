from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl


class MyHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path != "/whoami":
            self.send_response(404)
            self.end_headers()
            return

        cert = self.connection.getpeercert()

        common_name = ""

        for item in cert.get("subject", []):
            for name, value in item:
                if name == "commonName":
                    common_name = value

        response = common_name.encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


server = HTTPServer(("0.0.0.0", 8444), MyHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.load_cert_chain("server.crt", "server.key")

context.load_verify_locations(cafile="ca.crt")

context.verify_mode = ssl.CERT_REQUIRED

server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print("mTLS server started on port 8444", flush=True)

server.serve_forever()
