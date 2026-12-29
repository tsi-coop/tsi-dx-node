"""Background verification: an employer asks a verifier to check a candidate, the verifier returns the result, and the
employer can later ask whether that result still stands."""
import datetime
import random

from .node import DemoError

FOLDER = "feeds/background-verification"
SIDES = {"DF": "employer", "DP": "verifier"}
NODE, PEER = "EMPLOYER-NODE", "VERIFIER-A"
NEXT = {"DF": "send", "DP": "inbox"}


def requests(session):
    return session.seen.setdefault("requests", {})


def send(session, args):
    for verifier in session.connected(args.to):
        used, number = requests(session), None
        while number is None or number in used:
            number = "BGV-%04d" % random.randrange(10000)
        record = {"request_id": number,
                  "candidate_name": args.name or "Test %s" % random.choice(["Asha", "Ravi", "Meena", "Imran", "John"]),
                  "id_type": "PAN", "id_number": "ABCDE%04dF" % random.randrange(10000),
                  "checks": ["identity", "employment"], "requested_on": datetime.date.today().isoformat()}
        session.send(verifier, "request", record)
        used[number] = {"with": verifier, "candidate": record["candidate_name"]}
        session.save()
        print("Sent to %s: %s, %s (identity and employment)" % (verifier, number, record["candidate_name"]))


def inbox(session, args):
    known = requests(session)
    if session.role == "DF":
        session.arrivals("result", lambda peer, r: known.setdefault(r["request_id"], {"with": peer}).update(result=r))
    else:
        session.arrivals("request", lambda peer, r: known.__setitem__(r["request_id"], {"with": peer, "request": r}))
    if not known:
        print("Nothing to show yet")
    for key, item in known.items():
        result = item.get("result")
        outcome = "PENDING" if not result else "%s, valid until %s%s" % (
            result["outcome"], result["valid_until"], ": " + result["remarks"] if result.get("remarks") else "")
        if session.role == "DF":
            print("%s  to %s  %s  -> %s" % (key, item["with"], item.get("candidate", ""), outcome))
        else:
            r = item["request"]
            print("%s  from %s  %s  %s %s  checks: %s  -> %s%s" % (
                key, item["with"], r["candidate_name"], r["id_type"], r["id_number"], ", ".join(r["checks"]), outcome,
                " (withdrawn)" if item.get("withdrawn") else ""))


def listed(session, args):
    item = requests(session).get(args.argument or "")
    if not item:
        raise DemoError("Name a request that 'inbox' lists")
    return item


def answer(outcome):
    def action(session, args):
        item = listed(session, args)
        if item.get("result"):
            raise DemoError("%s is already answered: %s" % (args.argument, item["result"]["outcome"]))
        today = datetime.date.today()
        record = {"request_id": args.argument, "outcome": outcome, "verified_on": today.isoformat(),
                  "valid_until": (today + datetime.timedelta(days=365)).isoformat()}
        if args.reason:
            record["remarks"] = args.reason
        session.send(item["with"], "result", record)
        item["result"] = record
        session.save()
        print("%s %s; %s has been told" % (args.argument, outcome, item["with"]))
    return action


def withdraw(session, args):
    item = listed(session, args)
    if not item.get("result"):
        raise DemoError("%s has no result to withdraw" % args.argument)
    item["withdrawn"] = True
    session.save()
    print("%s withdrawn. Asked about it, this node now answers that it is no longer current." % args.argument)


def ask(session, args):
    item = listed(session, args)
    reply = session.ask(item["with"], "status", {"request_id": args.argument})
    print("%s answers: %s is %s%s" % (item["with"], args.argument, "still current" if reply["current"] else "NOT current",
                                      ", valid until " + reply["valid_until"] if reply.get("valid_until") else ""))


def answers(seen):
    current = {}
    for key, item in seen.get("requests", {}).items():
        if item.get("result"):
            current[key] = {"request_id": key, "current": not item.get("withdrawn")}
            if not item.get("withdrawn"):
                current[key]["valid_until"] = item["result"]["valid_until"]
    return {"status": {"key": "request_id", "answers": current, "default": {"request_id": "unknown", "current": False}}}


COMMANDS = {"send": ("DF", send), "inbox": (None, inbox), "ask": ("DF", ask), "withdraw": ("DP", withdraw),
            "verify": ("DP", answer("VERIFIED")), "discrepancy": ("DP", answer("DISCREPANCY")),
            "unable": ("DP", answer("UNABLE_TO_VERIFY"))}
