"""Loads a use case folder and runs its steps. Nothing here knows about any particular use case."""
import hashlib
import json
import uuid
import base64

from .node import DemoError, message, wait_until
from .stack import DEMO_DIR


def discover():
    """Every sub-folder holding a usecase.json (DEMO-021)."""
    return sorted(p.parent.name for p in DEMO_DIR.glob("*/usecase.json"))


class UseCase:
    def __init__(self, stack, name):
        self.stack, self.name = stack, name
        self.dir = DEMO_DIR / name
        self.spec = json.loads((self.dir / "usecase.json").read_text())
        self.parties = {party: stack.nodes[node] for party, node in self.spec["parties"].items()}
        self.contracts = {c["id"]: c for c in self.spec["contracts"]}
        self.ids = {}
        self.arrived = {}   # step id -> business record as the receiver holds it

    def load(self, path):
        return json.loads((self.dir / path).read_text())

    # --- borrowed DPDP roles: the only place that knows the message wrapper (TEST-004) ------------
    def wrap(self, record):
        subject = hashlib.sha256(("%s:%s" % (self.name, json.dumps(record, sort_keys=True))).encode()).hexdigest()[:16]
        return {"dpdp_ref": {"basis": {"type": "CONSENT", "artefact_id": "pca_demo_synthetic"},
                             "subject_ref": {"scheme": "FID_ID", "id": "sub_" + subject},
                             "purpose_code": self.spec["purpose_code"]},
                "payload": record}

    def schema(self, path):
        return {"$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "required": ["dpdp_ref", "payload"],
                "properties": {"dpdp_ref": {"type": "object"}, "payload": self.load(path)}}

    # --- contracts and applications -------------------------------------------------------------
    def set_up(self):
        for cid in self.contracts:
            self._contract(cid)

    def _title(self, contract):
        return "Demo %s: %s" % (self.spec["title"], contract["name"])

    def _contract(self, key):
        c = self.contracts[key]
        receiver, sender = self.parties[c["receiver"]], self.parties[c["sender"]]
        title = self._title(c)
        found = [x for x in receiver.admin("contracts", "list_contracts") if x.get("name") == title]
        if found:
            contract_id = found[0]["contract_id"]
        else:
            metadata = {"format": "json", "governance_rules": {"pii_anonymization": c.get("pii", {})}}
            if c["lane"] == "sync":
                metadata.update(sync_responder_url="http://responder:8099/%s/%s" % (self.name, key), sync_timeout_ms=10000,
                                response_schema=self.load(c["response_schema"]))
            contract_id = receiver.admin("contracts", "create_contract", name=title, description=self.spec["title"],
                                         interaction_type=c["lane"], schema_definition=self.schema(c["schema"]),
                                         metadata=metadata, pii_fields=sorted(c.get("pii", {})),
                                         retention_policy_days=30)["contract_id"]
        detail = receiver.admin("contracts", "get_contract", contract_id=contract_id)
        if not any(p.get("node_id") == sender.node_id for p in detail.get("participants", [])):
            receiver.admin("contracts", "invite_node", contract_id=contract_id, node_id=sender.node_id)

        def status(node):
            return next((x["status"] for x in node.admin("contracts", "list_contracts")
                         if x["contract_id"] == contract_id), None)

        if status(sender) != "Active":
            sender.admin("contracts", "accept_contract", contract_id=contract_id)
        for node in (sender, receiver):
            if status(node) != "Active":
                raise DemoError("Contract '%s' is not Active on node %s" % (title, node.label))
        self.ids[key] = contract_id
        self._app(sender, key)
        self._app(receiver, key)

    def _app(self, node, key):
        """The API key of this use case's application for one contract on one node, created once."""
        slot = "%s/%s/%s" % (self.name, key, node.label)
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
        """Runs one step and returns what to show. Raises DemoError when the outcome is not the expected one."""
        return getattr(self, "_step_" + step["action"])(step)

    def _call(self, step):
        c = self.contracts[step["contract"]]
        sender, receiver = self.parties[c["sender"]], self.parties[c["receiver"]]
        return c, sender, receiver, self._app(sender, step["contract"]), self._app(receiver, step["contract"])

    @staticmethod
    def _refused(step, why):
        expected = step["refused"]
        if expected.lower() not in why.lower():
            raise DemoError("Refused, but not for the expected reason '%s': %s" % (expected, why))
        return ["Refused: " + why]

    def _step_send(self, step):
        c, sender, receiver, send_key, receive_key = self._call(step)
        record = self.load(step["data"])
        status, body = sender.client(send_key, "initiate_transfer", contract_id=self.ids[step["contract"]],
                                     file_name="%s-%s.json" % (step["id"], uuid.uuid4().hex[:8]),
                                     file_data=base64.b64encode(json.dumps(self.wrap(record)).encode()).decode())
        if status >= 400:
            if "refused" in step:
                return self._refused(step, message(body))
            raise DemoError("Send failed (HTTP %s): %s" % (status, message(body)))
        transfer = body["transfer_id"]

        def finished():
            _, now = sender.client(send_key, "get_transfer_status", transfer_id=transfer)
            return now if isinstance(now, dict) and now.get("status") in ("Delivered", "Failed") else None

        outcome = wait_until(finished, "the transfer to finish")
        if outcome["status"] == "Failed":
            if "refused" in step:
                return self._refused(step, str(outcome.get("error")))
            raise DemoError("Transfer failed: %s" % outcome.get("error"))
        if "refused" in step:
            raise DemoError("This record must be refused, but it was delivered")

        def arrival():
            _, got = receiver.client(receive_key, "collect", limit=200)
            return next((x for x in got.get("arrivals", []) if x["transfer_id"] == transfer), None)

        seq = wait_until(arrival, "the arrival on the receiver")["arrival_seq"]
        status, body = receiver.client(receive_key, "view_forensic_payload", transfer_id=transfer)
        if status != 200:
            raise DemoError("The receiver cannot read what arrived: " + message(body))
        arrived = json.loads(body["payload"])["payload"]
        receiver.client(receive_key, "acknowledge", arrival_seqs=[seq])
        expected = dict(record)
        for field, rule in c.get("pii", {}).items():
            if field in expected:
                expected[field] = _anonymise(rule, str(expected[field]))
        if arrived != expected:
            raise DemoError("What arrived is not what was expected.\n  expected %s\n  arrived  %s" % (expected, arrived))
        self.arrived[step["id"]] = arrived
        return ["Sent:    " + json.dumps(record), "Arrived: " + json.dumps(arrived)]

    def _step_ask(self, step):
        c, sender, _, send_key, _ = self._call(step)
        record = self.load(step["data"])
        status, body = sender.client(send_key, "execute_sync_request", contract_id=self.ids[step["contract"]],
                                     request_payload=self.wrap(record), idempotency_key="demo-" + uuid.uuid4().hex)
        if status != 200:
            if "refused" in step:
                return self._refused(step, message(body))
            raise DemoError("Request failed (HTTP %s): %s" % (status, message(body)))
        if "refused" in step:
            raise DemoError("This request must be refused, but it was answered")
        reply = body["response_payload"]
        wrong = {k: v for k, v in step["reply"].items() if reply.get(k) != v}
        if wrong:
            raise DemoError("Unexpected reply %s, expected %s" % (reply, step["reply"]))
        return ["Asked:  " + json.dumps(record), "Answer: " + json.dumps(reply)]

    def _step_reconcile(self, step):
        """Compares one party's own records with a list it received, field by field."""
        key = step["key"]
        mine = {r[key]: r for r in self.load(step["mine"])}
        theirs = {r[key]: r for r in self.arrived[step["received_in"]][step["list"]]}
        found = {}
        for k in sorted(set(mine) | set(theirs)):
            if k not in theirs:
                found[k] = "not received"
            elif k not in mine:
                found[k] = "not in own records"
            else:
                differs = [f for f in step["compare"] if mine[k].get(f) != theirs[k].get(f)]
                if differs:
                    found[k] = "different " + ", ".join(differs)
        if found != step["mismatches"]:
            raise DemoError("Mismatches found %s, expected %s" % (found, step["mismatches"]))
        matched = len(set(mine) & set(theirs) - set(found))
        return ["%d records match" % matched] + ["Mismatch %s: %s" % item for item in found.items()]

    def _step_suspend(self, step):
        node = self.parties[step["party"]]
        self.stack.publish_registry(suspended=node.label)
        return ["The registry now lists %s as SUSPENDED" % node.node_id]

    def _step_reinstate(self, step):
        self.stack.publish_registry()
        return ["The registry lists both nodes as ACTIVE again"]


def _anonymise(rule, value):
    if rule == "MASK":
        return "****" + value[-4:] if len(value) > 4 else "****"
    if rule == "HASH":
        return hashlib.sha256(value.encode()).hexdigest()
    if rule == "TOKENIZE":
        return "[TOKEN:%s]" % uuid.UUID(bytes=hashlib.md5(value.encode()).digest(), version=3)
    return value
