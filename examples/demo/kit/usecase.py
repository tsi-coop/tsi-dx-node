"""Loads a use case folder and runs its steps. Nothing here knows about any particular use case."""
import base64
import hashlib
import json
import re
import uuid

from . import board
from .node import DemoError, message, wait_until
from .stack import DEMO_DIR


def discover():
    """Every sub-folder holding a usecase.json (DEMO-021), in the order each asks for, then by name."""
    found = DEMO_DIR.glob("*/usecase.json")
    return [p.parent.name for p in sorted(found, key=lambda p: (json.loads(p.read_text()).get("order", 1000), p.parent.name))]


class Remote:
    """The other organisation when it runs its node on its own machine: all that is known here is its node id."""
    local, label = False, None

    def __init__(self, node_id):
        self.node_id = node_id


class UseCase:
    def __init__(self, stack, name, parties=None):
        self.stack, self.name = stack, name
        self.dir = DEMO_DIR / name
        self.spec = json.loads((self.dir / "usecase.json").read_text())
        self.parties = parties or {party: stack.nodes[node] for party, node in self.spec["parties"].items()}
        self.contracts = {c["id"]: c for c in self.spec["contracts"]}
        self.ids = {}
        self.arrived = {}   # step id -> business record as the receiver holds it

    def load(self, path):
        return json.loads((self.dir / path).read_text())

    def schema(self, path):
        return {"$schema": "http://json-schema.org/draft-07/schema#", **self.load(path)}

    # --- contracts and applications -------------------------------------------------------------
    def set_up(self):
        """Does this machine's part of every contract. Returns what is still waiting for the other organisation."""
        return [waiting for waiting in map(self._contract, self.contracts) if waiting]

    def _with(self):
        """Keeps what belongs to one other organisation apart from the next one's."""
        return "".join("@" + p.node_id for p in self.parties.values() if not p.local)

    def _title(self, contract):
        title = "Demo %s: %s" % (self.spec["title"], contract["name"])
        sender, receiver = self.parties[contract["sender"]], self.parties[contract["receiver"]]
        if not (sender.local and receiver.local):
            title += " (%s to %s)" % (sender.node_id, receiver.node_id)
        return title

    def _contract(self, key):
        c = self.contracts[key]
        receiver, sender = self.parties[c["receiver"]], self.parties[c["sender"]]
        title = self._title(c)

        def find(node):
            return next((x for x in node.admin("contracts", "list_contracts") if x.get("name") == title), None)

        if receiver.local:   # the receiver authors the contract and invites the sender
            found = find(receiver)
            if found:
                contract_id = found["contract_id"]
            else:
                metadata = {"format": "json", "governance_rules": {"pii_anonymization": c.get("pii", {})}}
                if c["lane"] == "sync":
                    metadata.update(sync_responder_url="http://responder:8099/%s/%s" % (self.spec.get("responder", self.name), key),
                                    sync_timeout_ms=10000,
                                    response_schema=self.load(c["response_schema"]))
                contract_id = receiver.admin("contracts", "create_contract", name=title, description=self.spec["title"],
                                             interaction_type=c["lane"], schema_definition=self.schema(c["schema"]),
                                             metadata=metadata, pii_fields=sorted(c.get("pii", {})),
                                             retention_policy_days=30)["contract_id"]
            self.ids[key] = contract_id
            self._app(receiver, key)   # before the sender accepts: only applications that exist see an arrival
            detail = receiver.admin("contracts", "get_contract", contract_id=contract_id)
            invited = next((p for p in detail.get("participants", []) if p.get("node_id") == sender.node_id), None)
            # The node records the participant before it calls the peer, so an open invitation is sent again.
            if not invited or (not sender.local and invited.get("status") == "Invited"):
                receiver.admin("contracts", "invite_node", contract_id=contract_id, node_id=sender.node_id)

        if sender.local:   # the sender accepts
            found = find(sender)
            if not found:
                return "'%s': no invitation from %s yet" % (title, receiver.node_id)
            self.ids[key] = found["contract_id"]
            # Repeated for another organisation's node: the first confirmation may not have reached it.
            if found["status"] != "Active" or not receiver.local:
                sender.admin("contracts", "accept_contract", contract_id=self.ids[key])
            if find(sender)["status"] != "Active":
                raise DemoError("Contract '%s' is not Active on node %s" % (title, sender.label))
            self._app(sender, key)

        if receiver.local and find(receiver)["status"] != "Active":
            if sender.local:
                raise DemoError("Contract '%s' is not Active on node %s" % (title, receiver.label))
            return "'%s': waiting for %s to accept" % (title, sender.node_id)
        return None

    def _app(self, node, key):
        """The API key of this use case's application for one contract on one node, created once."""
        slot = "%s/%s/%s" % (self.name + self._with(), key, node.label)
        stored = self.stack.data["keys"].get(slot)
        if stored:
            status, body = node.client(stored, "list_contracts")
            if status == 200 and any(x["contract_id"] == self.ids[key] for x in body):
                return stored
        app = node.admin("apps", "create_app", name="demo-%s-%s" % (self.name, key), description="Partner demo",
                         authorized_contract_ids=[self.ids[key]])
        generated = node.admin("apps", "generate_api_key", app_id=app["id"])
        self.stack.data["keys"][slot] = [generated["api_key"], generated["api_secret"]]
        self.stack.save()
        return self.stack.data["keys"][slot]

    # --- steps ----------------------------------------------------------------------------------
    def run_step(self, step):
        """Runs one step and returns what happened, for the command line and the screens to show.

        Raises DemoError when the outcome is not the one the step expects.
        """
        return {"action": step["action"], **getattr(self, "_step_" + step["action"])(step)}

    def _call(self, step):
        c = self.contracts[step["contract"]]
        sender, receiver = self.parties[c["sender"]], self.parties[c["receiver"]]
        if step["contract"] not in self.ids:
            raise DemoError("The contract '%s' is not agreed yet" % c["name"])
        keys = [self._app(node, step["contract"]) if node.local else None for node in (sender, receiver)]
        return c, sender, receiver, keys[0], keys[1]

    def expected_arrival(self, contract, record):
        """The record as the receiver must hold it: the contract's personal fields anonymised."""
        expected = dict(record)
        for field, rule in contract.get("pii", {}).items():
            if field in expected:
                expected[field] = _anonymise(rule, str(expected[field]))
        return expected

    def inbox(self):
        """What the other organisation sent here: collected, checked, acknowledged and kept for later steps."""
        kept = self.stack.data.setdefault("arrived", {}).setdefault(self.name + self._with(), {})
        steps = {s["id"]: s for s in self.spec["steps"] if s["action"] == "send"}
        got = []
        for key, c in self.contracts.items():
            receiver = self.parties[c["receiver"]]
            if not receiver.local or c["lane"] != "async" or key not in self.ids:
                continue
            app = self._app(receiver, key)
            _, body = receiver.client(app, "collect", limit=200)
            for arrival in body.get("arrivals", []):
                status, payload = receiver.client(app, "view_forensic_payload", transfer_id=arrival["transfer_id"])
                if status != 200:
                    raise DemoError("Cannot read what arrived: " + message(payload))
                record = json.loads(payload["payload"])
                step = steps.get(arrival["file_name"].rsplit("-", 1)[0])
                if step:
                    if record != self.expected_arrival(c, self.load(step["data"])):
                        raise DemoError("'%s' did not arrive as expected: %s" % (step["label"], record))
                    kept[step["id"]] = record
                    got.append((step, record))
                receiver.client(app, "acknowledge", arrival_seqs=[arrival["arrival_seq"]])
        self.stack.save()
        self.arrived.update(kept)
        return got

    @staticmethod
    def _refused(step, why, result):
        expected = step["refused"]
        if expected.lower() not in why.lower():
            raise DemoError("Refused, but not for the expected reason '%s': %s" % (expected, why))
        # "Peer Rejected" means the message left this node and the other one refused it.
        by = result["to"] if "peer rejected" in why.lower() else result["from"]
        return {**result, "refused": {"by": by, "reason": plain_reason(why), "detail": why}}

    def _step_send(self, step):
        c, sender, receiver, send_key, receive_key = self._call(step)
        record = self.load(step["data"])
        result = {"from": c["sender"], "to": c["receiver"], "sent": record}
        status, body = sender.client(send_key, "initiate_transfer", contract_id=self.ids[step["contract"]],
                                     file_name="%s-%s.json" % (step["id"], uuid.uuid4().hex[:8]),
                                     file_data=base64.b64encode(json.dumps(record).encode()).decode())
        if status >= 400:
            if "refused" in step:
                return self._refused(step, message(body), result)
            raise DemoError("Send failed (HTTP %s): %s" % (status, message(body)))
        transfer = body["transfer_id"]
        result["transfer_id"] = transfer

        def finished():
            _, now = sender.client(send_key, "get_transfer_status", transfer_id=transfer)
            return now if isinstance(now, dict) and now.get("status") in ("Delivered", "Failed") else None

        outcome = wait_until(finished, "the transfer to finish")
        if outcome["status"] == "Failed":
            if "refused" in step:
                return self._refused(step, str(outcome.get("error")), result)
            raise DemoError("Transfer failed: %s" % outcome.get("error"))
        if "refused" in step:
            raise DemoError("This record must be refused, but it was delivered")

        if not receiver.local:
            return result   # delivered; only the receiving organisation can see what it holds

        def arrival():
            _, got = receiver.client(receive_key, "collect", limit=200)
            return next((x for x in got.get("arrivals", []) if x["transfer_id"] == transfer), None)

        seq = wait_until(arrival, "the arrival on the receiver")["arrival_seq"]
        status, body = receiver.client(receive_key, "view_forensic_payload", transfer_id=transfer)
        if status != 200:
            raise DemoError("The receiver cannot read what arrived: " + message(body))
        arrived = json.loads(body["payload"])
        receiver.client(receive_key, "acknowledge", arrival_seqs=[seq])
        expected = self.expected_arrival(c, record)
        if arrived != expected:
            raise DemoError("What arrived is not what was expected.\n  expected %s\n  arrived  %s" % (expected, arrived))
        self.arrived[step["id"]] = arrived
        if "board" in step:
            result["board"] = self._board(step, arrived, arrived["reporting_period_end"])
        return {**result, "arrived": arrived, "anonymised": sorted(set(c.get("pii", {})) & set(record))}

    def _step_ask(self, step):
        c, sender, receiver, send_key, _ = self._call(step)
        record = self.load(step["data"])
        result = {"from": c["sender"], "to": c["receiver"], "sent": record}
        key = "demo-" + uuid.uuid4().hex
        status, body = sender.client(send_key, "execute_sync_request", contract_id=self.ids[step["contract"]],
                                     request_payload=record, idempotency_key=key)
        if status != 200:
            if "refused" in step:
                return self._refused(step, message(body), result)
            raise DemoError("Request failed (HTTP %s): %s" % (status, message(body)))
        if "refused" in step:
            raise DemoError("This request must be refused, but it was answered")
        reply = body["response_payload"]
        wrong = {k: v for k, v in step["reply"].items() if reply.get(k) != v}
        if wrong:
            raise DemoError("Unexpected reply %s, expected %s" % (reply, step["reply"]))
        # The request as the receiving node logged it.
        log = receiver.admin("transfers", "list_sync_audit_logs")["data"] if receiver.local else []
        entry = next((x for x in log if x.get("idempotency_key") == key), None)
        if entry:
            seen = entry["request_payload"]
            seen = json.loads(seen) if isinstance(seen, str) else seen
            result["arrived"] = seen
            result["trace_id"] = entry.get("trace_id")
        return {**result, "reply": reply}

    def _step_reconcile(self, step):
        """Compares one party's own records with a list it received, field by field."""
        key = step["key"]
        if step["received_in"] not in self.arrived:
            raise DemoError("Run the step '%s' first" % step["received_in"])
        mine = {r[key]: r for r in self.load(step["mine"])}
        theirs = {r[key]: r for r in self.arrived[step["received_in"]][step["list"]]}
        found, rows = {}, []
        for k in sorted(set(mine) | set(theirs)):
            if k not in theirs:
                found[k] = "not received"
            elif k not in mine:
                found[k] = "not in own records"
            else:
                differs = [f for f in step["compare"] if mine[k].get(f) != theirs[k].get(f)]
                if differs:
                    found[k] = "different " + ", ".join(differs)
            rows.append({"key": k, "mine": mine.get(k), "theirs": theirs.get(k), "problem": found.get(k)})
        if found != step["mismatches"]:
            raise DemoError("Mismatches found %s, expected %s" % (found, step["mismatches"]))
        return {"key": key, "compare": step["compare"], "rows": rows,
                "matched": len(set(mine) & set(theirs) - set(found))}

    def _step_overdue(self, step):
        """Flags a periodic message whose successor did not come by the time the message itself promised.

        `at` and `due` name fields of the received records; times are compared as text, so use one ISO-8601 UTC form.
        """
        missing = [s for s in step["received_in"] if s not in self.arrived]
        if missing:
            raise DemoError("Run the step '%s' first" % missing[0])
        got = [self.arrived[s] for s in step["received_in"]]
        rows = []
        for i, record in enumerate(got):
            due = record[step["due"]]
            following = got[i + 1][step["at"]] if i + 1 < len(got) else None
            if following is not None:
                outcome = "next one on time" if following <= due else "next one late"
            else:
                outcome = "overdue" if step["as_of"] > due else "not yet due"
            rows.append({"at": record[step["at"]], "due": due, "outcome": outcome})
        outcomes = [r["outcome"] for r in rows]
        if outcomes != step["outcomes"]:
            raise DemoError("Found %s, expected %s" % (outcomes, step["outcomes"]))
        return {"as_of": step["as_of"], "at_field": step["at"], "due_field": step["due"], "rows": rows}

    def _board(self, step, heartbeat, as_of):
        """The receiver's dashboard for one heartbeat, checked against what the step expects."""
        made = board.build(self.load(step["board"]), heartbeat, as_of)
        got = {"overall": made["overall"], **made["counts"]}
        wrong = {k: got[k] for k, v in step.get("expect", {}).items() if got[k] != v}
        if wrong:
            raise DemoError("The dashboard shows %s, expected %s" % (wrong, step["expect"]))
        return made

    def _step_board(self, step):
        """The dashboard again at a later time, from the last heartbeat that arrived."""
        if step["received_in"] not in self.arrived:
            raise DemoError("Run the step '%s' first" % step["received_in"])
        return {"board": self._board(step, self.arrived[step["received_in"]], step["as_of"])}

    def _step_suspend(self, step):
        node = self.parties[step["party"]]
        self.stack.publish_registry(suspended=node.label)
        name = self.spec.get("party_names", {}).get(step["party"], step["party"])
        return {"note": "The registry now lists the %s (%s) as SUSPENDED" % (name.lower(), node.node_id),
                "suspended": step["party"]}

    def _step_reinstate(self, step):
        self.stack.publish_registry()
        return {"note": "The registry lists both nodes as ACTIVE again"}


def plain_reason(why):
    """The reason without the wrapping: a refusing node may answer with an HTML error page."""
    title = re.search(r"<title>\s*Error \d+ [A-Za-z ]+? - (.*?)\s*</title>", why)
    if title:
        return title.group(1)
    return re.sub(r"^(Governance Error: )?(Contract Violation: )?", "", why).strip()


def _anonymise(rule, value):
    if rule == "MASK":
        return "****" + value[-4:] if len(value) > 4 else "****"
    if rule == "HASH":
        return hashlib.sha256(value.encode()).hexdigest()
    if rule == "TOKENIZE":
        return "[TOKEN:%s]" % uuid.UUID(bytes=hashlib.md5(value.encode()).digest(), version=3)
    return value
