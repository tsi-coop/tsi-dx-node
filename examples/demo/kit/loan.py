"""Loan approvals: fintechs send applications; the bank approves or rejects them; the fintechs read the decisions."""
import random
import secrets

from .node import DemoError

FOLDER = "feeds/loan-approval"
SIDES = {"DF": "bank", "DP": "fintech"}
NODE, PEER = "BANK-NODE", "FINTECH-A"
NEXT = {"DF": "inbox", "DP": "send"}


def send(session, args):
    for bank in session.connected(args.to):
        record = {"application_id": "%s-%s" % (session.node_id, secrets.token_hex(3).upper()),
                  "applicant_name": args.name or "Test %s" % random.choice(["Asha", "Ravi", "Meena", "Imran", "John"]),
                  "applicant_pan": "ABCDE%04dF" % random.randrange(10000),
                  "applicant_phone": "9%09d" % random.randrange(10 ** 9),
                  "amount": args.amount or random.randrange(5, 100) * 10000,
                  "tenure_months": random.choice([12, 24, 36, 48]),
                  "monthly_income": random.randrange(30, 200) * 1000}
        session.send(bank, "application", record)
        print("Sent to %s: %s, %s, amount %s" % (bank, record["application_id"], record["applicant_name"], record["amount"]))


def inbox(session, args):
    bank = session.role == "DF"
    applications = session.seen.setdefault("applications", {})
    part = "application" if bank else "decision"
    session.arrivals(part, lambda peer, record: applications.__setitem__(record["application_id"], {"from": peer, part: record}))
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


def decide(decision):
    def action(session, args):
        item = session.seen.get("applications", {}).get(args.argument or "")
        if not item:
            raise DemoError("Name an application that 'inbox' has listed")
        if item.get("decision"):
            raise DemoError("%s is already %s" % (args.argument, item["decision"]["decision"]))
        record = {"application_id": args.argument, "decision": decision}
        if decision == "APPROVED":
            record["approved_amount"] = args.amount or item["application"]["amount"]
        if args.reason:
            record["reason"] = args.reason
        session.send(item["from"], "decision", record)
        item["decision"] = record
        session.save()
        print("%s %s; %s has been told" % (args.argument, decision, item["from"]))
    return action


COMMANDS = {"send": ("DP", send), "inbox": (None, inbox),
            "approve": ("DF", decide("APPROVED")), "reject": ("DF", decide("REJECTED"))}
