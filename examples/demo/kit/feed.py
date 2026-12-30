"""What the demos between machines share: data is sent by hand on a node that "host" or "join" is keeping connected.

The running "host" or "join" sets up the agreements and writes links.json (contract ids and application keys). The
commands in kit/loan.py, kit/bgv.py and kit/cyber.py read that, and keep what they have seen in feed.json.

Each of those modules names: FOLDER (its contracts), SIDES (what the first machine "a" and the invited "b" are called), NODE and PEER (the node ids
used in the guides), NEXT (the command to suggest once connected), COMMANDS (name to the side allowed and the
function) and, if it answers questions, answers(seen).
"""
import base64
import importlib
import json
import uuid

from partner import HOME, KIND, SCRIPT, PartnerStack

from .node import DemoError, message, wait_until


def demo():
    return importlib.import_module("kit." + KIND)


def first_node():
    """The node this machine joined, or None on the first machine (which "join" never ran on)."""
    path = HOME / "first-node"
    return path.read_text() if path.exists() else None


def side():
    return "b" if first_node() else "a"


def read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def write(path, value, mode=0o600):
    temporary = path.with_suffix(".tmp")
    temporary.touch()
    temporary.chmod(mode)
    temporary.write_text(json.dumps(value, indent=2))
    temporary.replace(path)


def prepare():
    """Makes what the responder answers from, out of what this node has recorded so far."""
    if hasattr(demo(), "answers"):
        (HOME / "answers").mkdir(exist_ok=True)
        write(HOME / "answers" / "responses.json", demo().answers(read(HOME / "feed.json", {})), mode=0o644)


class Session:
    """This node, its agreements with each other node, and what it has seen."""

    def __init__(self):
        self.stack = PartnerStack()
        self.stack.check_protocol("%s reset" % SCRIPT)
        self.side, self.node_id = side(), self.stack.node.node_id
        self.links = read(HOME / "links.json", {})
        self.seen = read(HOME / "feed.json", {})

    def save(self):
        write(HOME / "feed.json", self.seen)
        prepare()

    def connected(self, only=None):
        """The peers to act on: all of them, or the one named."""
        if not self.links:
            raise DemoError("Not connected yet: wait for 'Ready to exchange' in the terminal running 'host' or 'join'")
        if only and only not in self.links:
            raise DemoError("Not connected to %s. Connected to: %s" % (only, ", ".join(self.links)))
        return {only: self.links[only]} if only else self.links

    def send(self, peer, contract, record):
        """Sends one record on one agreement and waits until it is delivered or refused."""
        link = self.connected(peer)[peer][contract]
        data = base64.b64encode(json.dumps(record).encode()).decode()
        status, body = self.stack.node.client(link["key"], "initiate_transfer", contract_id=link["id"],
                                              file_name="record-%s.json" % uuid.uuid4().hex[:8], file_data=data)
        if status >= 400:
            raise DemoError("Not sent: " + message(body))

        def finished():
            _, now = self.stack.node.client(link["key"], "get_transfer_status", transfer_id=body["transfer_id"])
            return now if isinstance(now, dict) and now.get("status") in ("Delivered", "Failed") else None

        outcome = wait_until(finished, "the transfer to finish; it stays queued and is retried")
        if outcome["status"] == "Failed":
            raise DemoError("Not delivered: %s" % outcome.get("error"))

    def ask(self, peer, contract, record):
        """Asks one question and returns the answer the other side gave while this one waited."""
        link = self.connected(peer)[peer][contract]
        status, body = self.stack.node.client(link["key"], "execute_sync_request", contract_id=link["id"],
                                              request_payload=record,
                                              idempotency_key="demo-" + uuid.uuid4().hex)
        if status != 200:
            raise DemoError("No answer: " + message(body))
        return body["response_payload"]

    def arrivals(self, contract, keep):
        """Hands each new record on one agreement to keep(peer, record), and saves it before acknowledging it."""
        for peer, link in self.connected().items():
            key = link[contract]["key"]
            _, body = self.stack.node.client(key, "collect", limit=200)
            for arrival in body.get("arrivals", []):
                status, payload = self.stack.node.client(key, "view_forensic_payload", transfer_id=arrival["transfer_id"])
                if status != 200:
                    raise DemoError("Cannot read what arrived: " + message(payload))
                keep(peer, json.loads(payload["payload"]))
                self.save()
                self.stack.node.client(key, "acknowledge", arrival_seqs=[arrival["arrival_seq"]])


def command(args):
    this = demo()
    session = Session()
    name = args.command
    if name not in this.COMMANDS:
        raise DemoError("This demo has no '%s'. It has: %s" % (name, ", ".join(sorted(this.COMMANDS))))
    allowed, action = this.COMMANDS[name]
    if allowed and session.side != allowed:
        raise DemoError("'%s %s' is for the %s" % (SCRIPT, name, this.SIDES[allowed]))
    session.connected()
    action(session, args)
