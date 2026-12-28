"""The screens: a small web app on this machine that walks through a use case one step at a time (plan 2.6).

It uses the same use case folders and the same code as the command line. It holds the nodes' credentials, so it listens
on 127.0.0.1 only and every call needs the key printed in its address, which other web pages and users do not have.
"""
import hmac
import http.server
import json
import os
import pathlib
import secrets
import signal
import sys
import threading

from .node import DemoError
from .usecase import UseCase, discover

PAGE = pathlib.Path(__file__).resolve().parent / "screens.html"


class Screens:
    def __init__(self, stack):
        self.stack = stack
        self.cases, self.results = {}, {}
        self.suspended = None          # (use case, party) while a partner is suspended
        self.lock = threading.Lock()   # one step at a time: steps change the nodes

    def case(self, name):
        if name not in discover():
            raise DemoError("No such use case: %s" % name)
        if name not in self.cases:
            case = UseCase(self.stack, name)
            case.set_up()
            self.cases[name], self.results[name] = case, []
        return self.cases[name]

    def state(self):
        cases = []
        for name in discover():
            case = self.case(name)
            spec = case.spec
            cases.append({
                "name": name, "title": spec["title"], "description": spec["description"],
                "labels": spec.get("labels", {}),
                "parties": {p: {"name": spec.get("party_names", {}).get(p, p), "node_id": node.node_id,
                                "console": self.console(node)} for p, node in case.parties.items()},
                "steps": [{k: s.get(k) for k in ("id", "label", "action", "by", "note")} for s in spec["steps"]],
                "results": self.results[name],
            })
        return {"cases": cases,
                "suspended": self.suspended and {"case": self.suspended[0], "party": self.suspended[1]},
                "sign_in": {"email": self.stack.nodes["a"].email, "password": self.stack.nodes["a"].password}}

    @staticmethod
    def console(node):
        # Each node gets its own host name: the consoles' session cookies ignore the port, so two consoles on
        # "localhost" would sign each other out.
        return node.url if node.label == "a" else node.url.replace("localhost", "127.0.0.1")

    def run(self, name, index):
        """Runs step number index, which must be the next one not yet passed."""
        case = self.case(name)
        done = self.results[name]
        if index != len(done):
            raise DemoError("Steps run in order. Reload the page to see where this use case is.")
        if self.suspended and self.suspended[0] != name:
            raise DemoError("A partner is suspended by another use case. Finish it or start it again first.")
        step = case.spec["steps"][index]
        result = case.run_step(step)
        if step["action"] == "suspend":
            self.suspended = (name, step["party"])
        elif step["action"] == "reinstate":
            self.suspended = None
        done.append(result)

    def restart(self, name):
        self.case(name)
        if self.suspended:
            self.reinstate()
        self.results[name] = []
        self.cases[name].arrived = {}

    def reinstate(self):
        self.stack.publish_registry()
        self.suspended = None


def handler(screens, key):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send(200, "text/html; charset=utf-8", PAGE.read_bytes())
            elif self.path == "/api/state":
                self.api(lambda body: None)
            else:
                self.send(404, "text/plain", b"Not found")

        def do_POST(self):
            actions = {"/api/run": lambda b: screens.run(b["case"], b["step"]),
                       "/api/restart": lambda b: screens.restart(b["case"])}
            if self.path not in actions:
                return self.send(404, "text/plain", b"Not found")
            self.api(actions[self.path])

        def api(self, action):
            """Does the action and answers with the state afterwards, plus the error if it failed."""
            if not hmac.compare_digest(self.headers.get("X-Demo-Key", "").encode(), key.encode()):
                return self.send(403, "application/json", b'{"error": "Open the address printed by demo.py screens"}')
            try:
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length)) if length else {}
                with screens.lock:
                    error = None
                    try:
                        action(body)
                    except (DemoError, KeyError, ValueError) as e:
                        error = str(e)
                    answer = {**screens.state(), "error": error}
                self.send(200, "application/json", json.dumps(answer).encode())
            except (DemoError, KeyError, ValueError) as e:
                self.send(500, "application/json", json.dumps({"error": str(e)}).encode())

        def send(self, status, kind, data):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return Handler


def serve(stack, log):
    screens = Screens(stack)
    for name in discover():
        screens.case(name)   # contracts and applications ready before anyone clicks (DEMO-036)
    key = secrets.token_urlsafe(16)
    port = int(os.environ.get("DX_DEMO_PORT_SCREENS", 28090))
    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler(screens, key))
    except OSError as e:
        raise DemoError("Cannot serve the screens on port %d (set DX_DEMO_PORT_SCREENS): %s" % (port, e))
    log("Screens: http://127.0.0.1:%d/#%s" % (port, key))
    log("This address is private to this machine. Ctrl+C stops the screens; the nodes keep running.")

    def stop(*_):
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()
        with screens.lock:
            if screens.suspended:
                screens.reinstate()   # never leave a partner suspended
