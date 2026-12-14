
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
import json

notes = {}
next_id = 1


class MyHandler(BaseHTTPRequestHandler):

    def send_json(self, status, data):
        response = json.dumps(data, ensure_ascii=False).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def send_empty(self, status):
        self.send_response(status)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"OK")

        elif path == "/echo":
            params = parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]

            self.send_json(200, {"msg": msg})

        elif path.startswith("/notes/"):
            note_id = path[len("/notes/"):]

            if not note_id.isdigit():
                self.send_empty(404)
                return

            note_id = int(note_id)

            if note_id not in notes:
                self.send_empty(404)
            else:
                self.send_json(200, {
                    "id": note_id,
                    "text": notes[note_id]
                })

        else:
            self.send_empty(404)

    def do_POST(self):
        global next_id

        if self.path != "/notes":
            self.send_empty(404)
            return

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            self.send_empty(415)
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            data = json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_empty(400)
            return

        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_empty(400)
            return

        note_id = next_id
        next_id += 1

        notes[note_id] = data["text"]

        self.send_json(201, {"id": note_id})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if not path.startswith("/notes/"):
            self.send_empty(404)
            return

        note_id = path[len("/notes/"):]

        if not note_id.isdigit():
            self.send_empty(404)
            return

        note_id = int(note_id)

        if note_id not in notes:
            self.send_empty(404)
        else:
            del notes[note_id]
            self.send_empty(204)

    def do_PUT(self):
        if urlparse(self.path).path == "/notes":
            self.send_empty(405)
        else:
            self.send_empty(404)

    def do_PATCH(self):
        if urlparse(self.path).path == "/notes":
            self.send_empty(405)
        else:
            self.send_empty(404)


server = HTTPServer(("0.0.0.0", 8080), MyHandler)

print("Server started on port 8080")

server.serve_forever()
