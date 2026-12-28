"""Builds the image, runs the two demo nodes and gives them identities and a signed registry."""
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import time

from .node import DemoError, Node, message, post, wait_until

DEMO_DIR = pathlib.Path(__file__).resolve().parent.parent
REPO = DEMO_DIR.parent.parent
STATE = DEMO_DIR / ".state"
P2P_PORT = 8443
EMAIL = "admin@example.org"
# The demo borrows DPDP roles on v0.4: node a is the fiduciary, node b its declared processor.
NODES = {"a": ("DEMO-NODE-A", "DF"), "b": ("DEMO-NODE-B", "DP")}


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if result.returncode:
        raise DemoError("%s failed:\n%s" % (args[0], (result.stdout + result.stderr)[-3000:]))
    return result.stdout


class Stack:
    state = STATE

    def __init__(self):
        for tool in ("docker", "openssl", "mvn"):
            if not shutil.which(tool):
                raise DemoError("Required tool not found: " + tool)
        (STATE / "registry").mkdir(parents=True, exist_ok=True)   # made here so the bind mount is not root-owned
        self.data = self._load()
        self.ports = {n: int(os.environ.get("DX_DEMO_PORT_" + n.upper(), d)) for n, d in (("a", 28082), ("b", 28083))}
        self.nodes = {n: Node(n, node_id, role, "http://localhost:%d" % self.ports[n], "node-%s-server-1" % n,
                              EMAIL, self.data["admin_password"]) for n, (node_id, role) in NODES.items()}

    # --- state: generated secrets and API keys, never committed ---------------------------------
    def _load(self):
        path = self.state / "state.json"
        if path.exists():
            return json.loads(path.read_text())
        data = {"admin_password": "Aa1!" + secrets.token_hex(12), "db_password": secrets.token_hex(16),
                "jwt_a": secrets.token_hex(32), "jwt_b": secrets.token_hex(32),
                "token_a": secrets.token_hex(32), "token_b": secrets.token_hex(32), "keys": {}}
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

    def up(self, log, build=True):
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
            "node_id": node.node_id, "node_role": node.role, "fqdn": node.host, "network_port": P2P_PORT,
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
        a, b = self.nodes["a"], self.nodes["b"]
        time.sleep(1.1)   # the sequence number is the time in seconds and must increase
        args = [str(STATE / "registry"), a.node_id, "%s:%d" % (a.host, P2P_PORT), str(STATE / "node_a.pem"),
                b.node_id, "%s:%d" % (b.host, P2P_PORT), str(STATE / "node_b.pem")]
        if suspended:
            args.append(self.nodes[suspended].node_id)
        run(["mvn", "-q", "test-compile", "org.codehaus.mojo:exec-maven-plugin:3.2.0:java", "-Dexec.classpathScope=test",
             "-Dexec.mainClass=org.tsicoop.dxnode.devtools.DevRegistryTool", "-Dexec.args=" + " ".join(
                 '"%s"' % x for x in args)], cwd=REPO)
        for path in [STATE / "registry", *(STATE / "registry").rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        issued = (STATE / "registry" / "registry.jws").read_text()
        seq = json.loads(_b64url(issued.split(".")[1]))["seq"]
        for node in (a, b):
            wait_until(lambda: self._holds(node, seq), "node %s to load registry #%s" % (node.label, seq), seconds=90)

    @staticmethod
    def _holds(node, seq):
        node.try_admin("partners", "refresh_registry")
        status, body = node.try_admin("partners", "registry_status")
        return status == 200 and body.get("seq") == seq


def _b64url(text):
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
