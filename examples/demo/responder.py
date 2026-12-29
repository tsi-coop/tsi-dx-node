"""Stands in for the receiving organisation's system on sync calls.

POST /<use case>/<contract> is answered from <use case>/responses.json:
    {"<contract>": {"key": "<request field>", "answers": {"<value>": {...}}, "default": {...}}}
The files are read on every call, so a new or edited use case needs no restart.
"""
import http.server
import json
import pathlib
import re
import socketserver

ROOT = pathlib.Path(__file__).resolve().parent
LIVE = pathlib.Path("/answers")   # between machines: written by this node's own commands (kit/feed.py)
NAME = re.compile(r"^[a-z0-9-]+$")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        parts = self.path.strip("/").split("/")
        try:
            if len(parts) != 2 or not all(NAME.match(p) for p in parts):
                raise KeyError(self.path)
            folder = LIVE if parts[0] == "live" else ROOT / parts[0]
            rule = json.loads((folder / "responses.json").read_text())[parts[1]]
            request = json.loads(body)
            request = request.get("payload", request)
            self.reply(200, rule["answers"].get(str(request.get(rule["key"])), rule["default"]))
        except (OSError, KeyError, ValueError) as e:
            self.reply(404, {"error": "no sample response: %s" % e})

    def reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 8099), Handler).serve_forever()
