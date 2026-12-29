"""The short way to run the demo between machines: the first machine serves the registry, others join by one link.

The first machine ("host") runs the bank's node and a small web service with two things on it: the signed registry, and
one join address per invitation. A new node ("join") gets the trust root from its link, starts, opens its tunnel and
sends its card back. After that every running node does its own side of each use case with every node it is paired with.

The link is the trust: whoever uses it first owns that node ID. Both sides print key fingerprints to compare. The
traffic passes through Cloudflare, which can read and could alter it, so this is for synthetic data only.
"""
import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request

import registry
from partner import (HOME, NODE_ID, ROLES, PartnerStack, close_registry_tunnel, init, log, play, registry_tunnel,
                     steps_of)

from .node import DemoError, wait_until
from .stack import DEMO_DIR, run
from .usecase import Remote, UseCase, discover

PORT = int(os.environ.get("DX_JOIN_PORT", 28190))
IMAGE = os.environ.get("DX_CLOUDFLARED_IMAGE", "cloudflare/cloudflared:2026.12.2")
QUICK = re.compile(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com")   # api. appears in error messages
# Stand-ins for join_test.py, which has no tunnel: where this node and the registry can be reached.
OWN_URL, REGISTRY_URL = os.environ.get("DX_PARTNER_URL"), os.environ.get("DX_OPERATOR_URL")
TICK = int(os.environ.get("DX_PARTNER_TICK", 10))


def fingerprint(value):
    return hashlib.sha256(registry.compact(value)).hexdigest()[:16]   # as registry.py prints it


def request(url, body=None, patience=180):
    """GET, or POST of a JSON body. A new quick tunnel address takes a while to work, so failures are retried."""
    deadline = time.time() + patience
    while True:
        try:
            call = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(),
                                          headers={"User-Agent": "dx-demo", "Content-Type": "application/json"})
            with urllib.request.urlopen(call, timeout=60) as response:
                return response.read(2_000_000)
        except urllib.error.HTTPError as e:
            if e.code in (400, 403, 404):   # an answer from the service, not from a tunnel that is still starting
                raise DemoError("Refused by %s: %s" % (url.split("/join/")[0], e.read(500).decode(errors="replace")))
            problem = e
        except OSError as e:
            problem = e
        if time.time() > deadline:
            raise DemoError("Cannot reach %s: %s" % (url.split("/join/")[0], problem))
        time.sleep(5)


# --- this machine's node ------------------------------------------------------------------------------------------

def start_node(args):
    stack = PartnerStack()
    stack.up(log, build=not args.no_build)
    if not OWN_URL:
        stack.compose("--profile", "tunnel", "up", "-d", "tunnel")
        log("Tunnel open: anyone who knows its address can send requests to this node's two peer addresses")
    return stack


def own_card(stack):
    def read():
        try:
            return stack.card(OWN_URL)[0]
        except DemoError:
            return None
    return json.loads(wait_until(read, "the tunnel's address", seconds=90, every=3).read_text())


def initialise(node_id, role, trust_root_file):
    if not (HOME / "state.json").exists():
        init(type("Args", (), {"node_id": node_id, "role": role, "trust_root": str(trust_root_file)}))
        return
    held = json.loads((HOME / "state.json").read_text())
    trusted = json.loads((HOME / "registry" / "trust-root.json").read_text())
    if held["node_id"] != node_id or held["role"] != ROLES[role] or trusted != json.loads(trust_root_file.read_text()):
        raise DemoError("%s already holds another node (%s) or another registry. 'partner.py reset' deletes it."
                        % (HOME, held["node_id"]))


# --- the exchange -------------------------------------------------------------------------------------------------

def peers(node):
    """The active nodes this one is paired with, from the registry it holds."""
    path = HOME / "registry" / "registry.jws"
    if not path.exists():
        return []
    payload = path.read_text().split(".")[1]
    nodes = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["nodes"]
    mine = next((n for n in nodes if n["node_id"] == node.node_id and n["status"] == "ACTIVE"), None)
    if not mine:
        return []
    return [n["node_id"] for n in nodes if n["status"] == "ACTIVE" and (
        n["node_id"] in mine.get("declared_processors", []) or node.node_id in n.get("declared_processors", []))]


class Exchange:
    """Moves every use case with every peer as far as the other side allows, one call to advance() at a time."""

    def __init__(self, stack):
        self.stack, self.said = stack, {}

    def say(self, what, line):
        said, when = self.said.get(what, (None, 0))
        if said != line or time.time() - when > 120:   # repeated now and then, so that silence means progress
            self.said[what] = (line, time.time())
            log(line)

    def advance(self):
        again = HOME / "again"
        if again.exists():
            again.unlink()
            self.stack.data["exchanged"], self.said = {}, {}
            self.stack.save()
        for peer in peers(self.stack.node):
            for name in discover():
                try:
                    self.use_case(name, peer)
                except (DemoError, KeyError, OSError) as e:
                    self.say((name, peer), "%s with %s: not yet, will retry (%s)" % (name, peer, str(e)[:300]))

    def use_case(self, name, peer):
        progress = self.stack.data.setdefault("exchanged", {}).setdefault("%s@%s" % (name, peer), {})
        if progress.get("done"):
            return
        spec = json.loads((DEMO_DIR / name / "usecase.json").read_text())
        side = {"DF": "a", "DP": "b"}[self.stack.node.role]
        me = next(p for p, node in spec["parties"].items() if node == side)
        other = next(p for p in spec["parties"] if p != me)
        case = UseCase(self.stack, name, {me: self.stack.node, other: Remote(peer)})
        waiting = case.set_up()
        self.stack.save()
        if waiting:
            self.say((name, peer), "%s with %s: waiting for the other side to agree" % (name, peer))
            return
        if not progress.get("sent"):
            print("==> %s with %s: sending, as %s" % (name, peer, me))
            progress["failed"] = play(case, steps_of(case, me))
            progress["sent"] = True
            self.stack.save()
        for step, record in case.inbox():
            print("  received  %s, from %s\n            %s" % (step["label"], peer, json.dumps(record)))
        expected = {s["id"] for s in steps_of(case, other) if s["action"] == "send" and "refused" not in s}
        if expected - set(case.arrived):
            self.say((name, peer), "%s with %s: waiting for what they send" % (name, peer))
            return
        compare = [s for s in case.spec["steps"] if s.get("by") == me and s["action"] in ("reconcile", "overdue")]
        progress["failed"] += play(case, compare)
        progress["done"] = True
        self.stack.save()
        log("%s with %s: %s" % (name, peer, "%d step(s) FAILED" % progress["failed"] if progress["failed"] else "DONE"))


# --- the first machine --------------------------------------------------------------------------------------------

class Service(http.server.BaseHTTPRequestHandler):
    """The signed registry, and one join address per invitation. Nothing else, and never anything in private/."""
    changed = threading.Event()
    timeout = 30

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def invitation(self):
        match = re.fullmatch(r"/join/([0-9a-f]{32})", self.path)
        return match and match.group(1), match and registry.load().get("invites", {}).get(match.group(1))

    def do_GET(self):
        if self.path == "/registry.jws" and (registry.PUBLIC / "registry.jws").exists():
            return self.answer(200, (registry.PUBLIC / "registry.jws").read_bytes())
        _, invite = self.invitation()
        if not invite:
            return self.answer(404, b"Not found")
        trust_root = json.loads((registry.PUBLIC / "trust-root.json").read_text())
        self.answer(200, json.dumps({"node_id": invite["node_id"], "role": invite["role"], "trust_root": trust_root}).encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        code, invite = self.invitation()
        if not invite or not 0 < length <= 16_384:
            return self.answer(404, b"Not found")
        try:
            card = json.loads(self.rfile.read(length))
            with registry.locked():
                accept(code, card)
        except (registry.Refused, ValueError, KeyError, AttributeError, TypeError) as e:
            return self.answer(403, str(e).encode())
        self.changed.set()
        self.answer(200, b"{}")

    def log_message(self, *args):
        pass


def accept(code, card):
    """Lists the node that used an invitation, pairs it and publishes. The first key to arrive owns the invitation."""
    data = registry.load()
    invite = data["invites"][code]
    if card.get("node_id") != invite["node_id"] or card.get("role") != ROLES[invite["role"]]:
        raise registry.Refused("The card does not match the invitation")
    key = registry.ec_jwk(str(card.get("certificate")))
    if invite.get("key") not in (None, key):
        raise registry.Refused("This invitation has been used by another node")
    old = data["members"].get(invite["node_id"])
    first = invite.get("key") is None
    registry.add_card(card, replace=first)
    for other in invite["with"]:
        registry.pair(*((invite["node_id"], other) if invite["role"] == "fiduciary" else (other, invite["node_id"])))
    data = registry.load()
    data["invites"][code]["key"] = key
    registry.save(data)
    if not old or old["fqdn"] != card["fqdn"] or first:
        registry.publish(24 * 3600)
        log("%s joined at %s, key %s (compare with what that machine prints)"
            % (invite["node_id"], card["fqdn"], fingerprint(key)))


def public_url():
    """The registry service's address, opening its tunnel if it is not already running."""
    if REGISTRY_URL:
        return REGISTRY_URL
    name = registry_tunnel()
    state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name], capture_output=True, text=True)
    if state.stdout.strip() != "true":
        close_registry_tunnel()
        # On the host network so that it can reach a service that listens on this machine only. Linux.
        run(["docker", "run", "-d", "--name", name, "--network", "host", "--restart", "unless-stopped", IMAGE,
             "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:%d" % PORT])

    def found():
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
        addresses = QUICK.findall(logs.stdout + logs.stderr)
        return addresses[-1] if addresses else None
    return wait_until(found, "the registry tunnel's address", seconds=90, every=3)


def host(args):
    if not shutil.which("docker") or not shutil.which("openssl"):
        raise DemoError("Docker and openssl are needed")
    if not (registry.PRIVATE / "signer.key").exists():
        registry.init()
    held = (HOME / "state.json").exists()
    node_id = args.node_id or (json.loads((HOME / "state.json").read_text())["node_id"] if held else "BANK-NODE")
    initialise(node_id, "fiduciary", registry.PUBLIC / "trust-root.json")
    stack = start_node(args)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = public_url()
    exchange, published, listed = Exchange(stack), 0, None
    try:
        while True:
            try:
                card = own_card(stack)
                with registry.locked():
                    if card != listed or time.time() - published > 600:
                        registry.add_card(card, replace=False)
                        registry.publish(24 * 3600)
                        published = time.time()
                stack.fetch(str(registry.PUBLIC / "registry.jws"))
                if listed is None:
                    (registry.PRIVATE / "url").write_text(url)
                    log("Ready as %s. Invite a node, in another terminal:  ./partner.py invite ID --role processor" % node_id)
                    log("Registry at %s. Leave this running; Ctrl+C stops serving but keeps the address." % url)
                listed = card
                exchange.advance()
            except (DemoError, registry.Refused, OSError) as e:
                log("Will retry: %s" % e)
            Service.changed.wait(TICK)
            Service.changed.clear()
    finally:
        server.shutdown()


def invite(args):
    node_id, role = args.argument, args.role
    if not NODE_ID.match(node_id or "") or role not in ROLES:
        raise DemoError("invite NODE-ID --role fiduciary|processor")
    if not (registry.PRIVATE / "url").exists():
        raise DemoError("Run 'partner.py host' first, and leave it running")
    own = json.loads((HOME / "state.json").read_text())["node_id"]
    with registry.locked():
        data = registry.load()
        other_role = {"processor": "DF", "fiduciary": "DP"}[role]
        others = args.with_ or ([own] if role == "processor" else
                                sorted(i for i, m in data["members"].items() if m["role"] == other_role))
        unknown = [i for i in others if data["members"].get(i, {}).get("role") != other_role]
        if unknown or node_id == own:
            raise DemoError("Cannot pair %s with %s" % (node_id, ", ".join(unknown) or "itself"))
        data["invites"] = {c: i for c, i in data.get("invites", {}).items() if i["node_id"] != node_id}
        code = secrets.token_hex(16)
        data["invites"][code] = {"node_id": node_id, "role": role, "with": others}
        registry.save(data)
    root = json.loads((registry.PUBLIC / "trust-root.json").read_text())
    log("%s will exchange with: %s" % (node_id, ", ".join(others) or "nobody yet (no processor has joined)"))
    log("Registry key fingerprint: %s" % fingerprint(root))
    log("Send this privately. On the new machine, in examples/demo:")
    print("\n  ./partner.py join %s/join/%s\n" % ((registry.PRIVATE / "url").read_text(), code))


# --- a new node ---------------------------------------------------------------------------------------------------

def join(args):
    link = args.argument or ""
    allowed = r"https?" if os.environ.get("DX_SIM_DIR") else "https"
    match = re.fullmatch(r"(%s://[A-Za-z0-9.:-]+)/join/[0-9a-f]{32}" % allowed, link)
    if not match:
        raise DemoError("join needs the link that 'partner.py invite' printed")
    invitation = json.loads(request(link))
    node_id, role = str(invitation["node_id"]), invitation["role"]
    if not NODE_ID.match(node_id) or role not in ROLES:
        raise DemoError("The invitation is not usable")
    offered = DEMO_DIR / ".state-trust-root.json"
    offered.write_text(json.dumps(invitation["trust_root"]))
    try:
        initialise(node_id, role, offered)
    finally:
        offered.unlink()
    log("Joining as %s (%s). Registry key fingerprint: %s" % (node_id, role, fingerprint(invitation["trust_root"])))
    stack = start_node(args)
    exchange, sent = Exchange(stack), None
    while True:
        try:
            card = own_card(stack)
            if card != sent:   # also after a restart, when the tunnel has a new address
                request(link, card)
                log("Joined at %s. This node's key: %s" % (card["fqdn"], fingerprint(registry.ec_jwk(card["certificate"]))))
                log("Leave this running. To stop: Ctrl+C, then ./partner.py down")
                sent = card
            stack.fetch(match.group(1) + "/registry.jws")
            exchange.advance()
        except (DemoError, OSError, ValueError, IndexError, KeyError) as e:
            log("Will retry: %s" % e)
        time.sleep(TICK)


def demo(args):
    if not (HOME / "state.json").exists():
        raise DemoError("No node here yet: start with 'host' or 'join'")
    (HOME / "again").touch()
    log("The running 'host' or 'join' exchanges everything again. Watch its terminal.")
