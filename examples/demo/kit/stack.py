"""Builds the image, runs the two demo nodes and gives them identities and a signed registry."""
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import time

from .node import DemoError, Node, message, post, wait_until

DEMO_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO = DEMO_DIR.parent.parent
STATE = DEMO_DIR / ".state"   # generated secrets, keys and the signed registry
P2P_PORT = 8443
EMAIL = "admin@example.org"
PROTOCOL, ROLE = "demo", "PARTNER"   # the demo pack has one role
NODES = {"a": "DEMO-NODE-A", "b": "DEMO-NODE-B"}


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if result.returncode:
        raise DemoError("%s failed:\n%s" % (args[0], (result.stdout + result.stderr)[-3000:]))
    return result.stdout


class Stack:
    state = STATE

    def __init__(self):
        for tool in ("docker", "openssl") + (() if "DX_IMAGE" in os.environ else ("mvn",)):
            if not shutil.which(tool):
                raise DemoError("Required tool not found: " + tool)
        (STATE / "registry").mkdir(parents=True, exist_ok=True)   # made here so the bind mount is not root-owned
        self.data = self._load()
        self.ports = {n: int(os.environ.get("DX_DEMO_PORT_" + n.upper(), d)) for n, d in (("a", 28082), ("b", 28083))}
        self.nodes = {n: Node(n, node_id, "http://localhost:%d" % self.ports[n], "node-%s-server-1" % n,
                              EMAIL, self.data["admin_password"]) for n, node_id in NODES.items()}

    # --- state: generated secrets and API keys, never committed ---------------------------------
    def _load(self):
        path = self.state / "state.json"
        if path.exists():
            return json.loads(path.read_text())
        data = {"admin_password": "Aa1!" + secrets.token_hex(12), "db_password": secrets.token_hex(16),
                "jwt_a": secrets.token_hex(32), "jwt_b": secrets.token_hex(32),
                "token_a": secrets.token_hex(32), "token_b": secrets.token_hex(32), "keys": {}, "protocol": PROTOCOL}
        self.data = data
        self.save()
        return data

    def save(self):
        path = self.state / "state.json"
        path.touch(mode=0o600)
        path.write_text(json.dumps(self.data, indent=2))

    # --- containers -----------------------------------------------------------------------------
    def compose(self, *args):
        d = self.data
        env = dict(os.environ, DX_DEMO_IMAGE=self.image(), DX_DEMO_DB_PASSWORD=d["db_password"],
                   DX_DEMO_JWT_A=d["jwt_a"], DX_DEMO_JWT_B=d["jwt_b"],
                   DX_DEMO_TOKEN_A=d["token_a"], DX_DEMO_TOKEN_B=d["token_b"],
                   DX_DEMO_PORT_A=str(self.ports["a"]), DX_DEMO_PORT_B=str(self.ports["b"]))
        return run(["docker", "compose", "-f", str(DEMO_DIR / "docker-compose.yml"), *args], env=env)

    @staticmethod
    def image():
        return os.environ.get("DX_IMAGE", "tsi-dx-node:demo")

    def build(self):
        run(["mvn", "-q", "package", "-DskipTests"], cwd=REPO)
        run(["docker", "build", "-q", "-t", self.image(), "."], cwd=REPO)

    def check_protocol(self, how):
        """A node set up before the demo pack holds a DPDP database, which cannot be carried over."""
        if self.data.get("protocol") != PROTOCOL:
            raise DemoError("%s holds a node set up for an earlier version of the demo. '%s' deletes it; then start again."
                            % (self.state, how))

    def up(self, log, build=True):
        self.check_protocol("./demo.py reset")
        if build and "DX_IMAGE" not in os.environ:
            log("Building %s from this checkout" % self.image())
            self.build()
        log("Starting the two demo nodes (%s)" % self.image())
        self.compose("up", "-d")
        for node in self.nodes.values():
            wait_until(lambda: self._answers(node), node.url, seconds=180, every=2)
        log("Setting up identities, administrators and the registry")
        for name, node in self.nodes.items():
            self._initialise(name, node)
            self._activate_identity(name, node)
        self.publish_registry()

    def down(self, volumes=False):
        self.compose("down", *(["-v"] if volumes else []))
        if volumes:
            shutil.rmtree(STATE)

    @staticmethod
    def _answers(node):
        try:
            post(node.url + "/api/admin/login", {"_func": "admin_login", "email": "x@example.org", "password": "x"}, timeout=5)
            return True
        except (DemoError, ConnectionError):
            return False

    def _initialise(self, name, node):
        status, body = post(node.url + "/api/admin/registeradmin", {
            "node_id": node.node_id, "node_role": ROLE, "fqdn": node.host, "network_port": P2P_PORT,
            "username": "admin", "email": node.email, "password": node.password, "confirm": node.password,
            "setup_token": self.data["token_" + name]})
        if status not in (201, 409):
            raise DemoError("Setting up node %s failed (HTTP %s): %s" % (name, status, message(body)))
        node.login()

    def _activate_identity(self, name, node):
        key, cert = self.state / ("node_%s.key" % name), self.state / ("node_%s.pem" % name)
        if not (key.exists() and cert.exists()):
            run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", str(key), "-out", str(cert), "-days", "365", "-subj", "/CN=%s/O=TSI DX Node Demo" % node.host])
            key.chmod(0o600)
        node.admin("node", "import_node_certificate", certificate_pem=cert.read_text(), private_key_pem=key.read_text())

    # --- registry -------------------------------------------------------------------------------
    def publish_registry(self, suspended=None):
        """Signs a new registry snapshot (optionally with one node SUSPENDED) and waits until both nodes hold it."""
        operator = self.state / "operator"   # the registry's signing key; the nodes see only what it publishes

        def registry(*args):
            run([sys.executable, str(DEMO_DIR / "registry.py"), *args], env=dict(os.environ, DX_REGISTRY_HOME=str(operator)))

        if not (operator / "private" / "signer.key").exists():
            registry("init")
        for name, node in self.nodes.items():
            card = self.state / ("node_%s.card.json" % name)
            card.write_text(json.dumps({"node_id": node.node_id, "fqdn": "%s:%d" % (node.host, P2P_PORT),
                                        "certificate": (self.state / ("node_%s.pem" % name)).read_text()}))
            registry("add", str(card), "--replace")
            registry("suspend" if name == suspended else "reinstate", node.node_id)
        registry("publish", "--valid", "86400")
        for name in ("registry.jws", "trust-root.json"):
            temporary = self.state / "registry" / (name + ".tmp")
            shutil.copyfile(operator / "public" / name, temporary)
            temporary.chmod(0o644)
            temporary.replace(self.state / "registry" / name)
        (self.state / "registry" / "profile").mkdir(mode=0o755, exist_ok=True)   # the demo pack has no service profiles
        issued = (self.state / "registry" / "registry.jws").read_text()
        seq = json.loads(_b64url(issued.split(".")[1]))["seq"]
        for node in self.nodes.values():
            wait_until(lambda: self._holds(node, seq), "node %s to load registry #%s" % (node.label, seq), seconds=90)

    @staticmethod
    def _holds(node, seq):
        node.try_admin("partners", "refresh_registry")
        status, body = node.try_admin("partners", "registry_status")
        return status == 200 and body.get("seq") == seq


def _b64url(text):
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
