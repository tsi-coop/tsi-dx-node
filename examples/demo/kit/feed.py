"""Loan approvals, driven by hand on a node that "host" or "join" is keeping connected.

A fintech sends applications; the bank reads them and approves or rejects; the fintech reads the decisions. The running
"host" or "join" sets up the agreements and writes links.json (contract ids and application keys). These commands only
read that, and keep what they have seen in feed.json.
"""
import base64
import json
import random
import secrets
import uuid

from partner import HOME, PartnerStack

from .node import DemoError, message, wait_until
from .usecase import UseCase

NAME = "feeds/loan-approval"


def read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def write(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.touch(mode=0o600)
    temporary.write_text(json.dumps(value, indent=2))
    temporary.replace(path)


def opened():
    """This node, its agreements with each other node, and what it has seen."""
    stack = PartnerStack()
    links = read(HOME / "links.json", {})
    if not links:
        raise DemoError("Not connected yet: wait for 'Ready to exchange' in the terminal running 'host' or 'join'")
    return stack, links, read(HOME / "feed.json", {"applications": {}})


def only(stack, role, command):
    if stack.node.role != role:
        raise DemoError("'%s' is for the %s" % (command, {"DF": "bank", "DP": "fintech"}[role]))


def transfer(stack, link, record):
    """Sends one record on one agreement and waits until it is delivered or refused."""
    case = UseCase(stack, NAME, {"me": stack.node})   # for the message wrapper only
    status, body = stack.node.client(link["key"], "initiate_transfer", contract_id=link["id"],
                                     file_name="record-%s.json" % uuid.uuid4().hex[:8],
                                     file_data=base64.b64encode(json.dumps(case.wrap(record)).encode()).decode())
    if status >= 400:
        raise DemoError("Not sent: " + message(body))

    def finished():
        _, now = stack.node.client(link["key"], "get_transfer_status", transfer_id=body["transfer_id"])
        return now if isinstance(now, dict) and now.get("status") in ("Delivered", "Failed") else None

    outcome = wait_until(finished, "the transfer to finish; it stays queued and is retried")
    if outcome["status"] == "Failed":
        raise DemoError("Not delivered: %s" % outcome.get("error"))


def send(args):
    stack, links, _ = opened()
    only(stack, "DP", "send")
    for bank, link in links.items():
        record = {"application_id": "%s-%s" % (stack.node.node_id, secrets.token_hex(3).upper()),
                  "applicant_name": args.name or "Test %s" % random.choice(["Asha", "Ravi", "Meena", "Imran", "John"]),
                  "applicant_pan": "ABCDE%04dF" % random.randrange(10000),
                  "applicant_phone": "9%09d" % random.randrange(10 ** 9),
                  "amount": args.amount or random.randrange(5, 100) * 10000,
                  "tenure_months": random.choice([12, 24, 36, 48]),
                  "monthly_income": random.randrange(30, 200) * 1000}
        transfer(stack, link["application"], record)
        print("Sent to %s: %s, %s, amount %s" % (bank, record["application_id"], record["applicant_name"], record["amount"]))


def collect(stack, link):
    """The records that have arrived on one agreement and have not been read before."""
    _, body = stack.node.client(link["key"], "collect", limit=200)
    for arrival in body.get("arrivals", []):
        status, payload = stack.node.client(link["key"], "view_forensic_payload", transfer_id=arrival["transfer_id"])
        if status != 200:
            raise DemoError("Cannot read what arrived: " + message(payload))
        yield json.loads(payload["payload"])["payload"]
        stack.node.client(link["key"], "acknowledge", arrival_seqs=[arrival["arrival_seq"]])


def inbox(args):
    stack, links, seen = opened()
    bank = stack.node.role == "DF"
    applications = seen["applications"]
    for peer, link in links.items():
        for record in collect(stack, link["application" if bank else "decision"]):
            if bank:
                applications[record["application_id"]] = {"from": peer, "application": record}
            else:
                applications[record["application_id"]] = {"from": peer, "decision": record}
            write(HOME / "feed.json", seen)   # before it is acknowledged, so that nothing is lost
    if not applications:
        print("Nothing has arrived yet")
    for key, item in applications.items():
        decision = item.get("decision")
        outcome = "PENDING" if not decision else " ".join(str(x) for x in (
            decision["decision"], decision.get("approved_amount", ""), decision.get("reason", "")) if x != "")
        if bank:
            a = item["application"]
            print("%s  from %s  %s  PAN %s  amount %s over %s months, income %s  -> %s" % (
                key, item["from"], a["applicant_name"], a["applicant_pan"], a["amount"], a["tenure_months"],
                a["monthly_income"], outcome))
        else:
            print("%s  from %s  -> %s" % (key, item["from"], outcome))


def decide(args, decision):
    stack, links, seen = opened()
    only(stack, "DF", decision[:-1].lower())
    item = seen["applications"].get(args.argument or "")
    if not item:
        raise DemoError("Name an application that 'inbox' has listed")
    if item.get("decision"):
        raise DemoError("%s is already %s" % (args.argument, item["decision"]["decision"]))
    record = {"application_id": args.argument, "decision": decision}
    if decision == "APPROVED":
        record["approved_amount"] = args.amount or item["application"]["amount"]
    if args.reason:
        record["reason"] = args.reason
    transfer(stack, links[item["from"]]["decision"], record)
    item["decision"] = record
    write(HOME / "feed.json", seen)
    print("%s %s; %s has been told" % (args.argument, decision, item["from"]))
