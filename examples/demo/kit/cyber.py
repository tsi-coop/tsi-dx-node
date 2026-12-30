"""Cyber assurance (preview): a vendor reports its control results and incidents to each of its client banks, and a bank
can ask where one control stands. The vendor runs the first machine. It is not tprm compatible."""
import datetime
import random
import secrets

from .node import DemoError

FOLDER = "feeds/cyber-assurance"
SIDES = {"a": "vendor", "b": "bank"}
NODE, PEER = "VENDOR-NODE", "BANK-A"
NEXT = {"a": "heartbeat", "b": "inbox"}
CONTROLS = ["backup.restore_verified", "encryption.at_rest", "access.mfa_enforced"]
RESULTS = {"pass": "PASS", "partial": "PARTIAL", "fail": "FAIL", "na": "NOT_APPLICABLE"}
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def controls(seen):
    """This vendor's own view of its controls; all pass until "control" says otherwise."""
    return {**dict.fromkeys(CONTROLS, "PASS"), **seen.get("controls", {})}


def measured(name, result):
    return {"control_id": name, "result": result, "source": "SELF_DECLARED", "observed_at": stamp(now()),
            "valid_until": stamp(now() + datetime.timedelta(days=30))}


def control(session, args):
    if args.argument is None:
        for name, result in controls(session.seen).items():
            print("%-26s %s" % (name, result))
        return
    if args.argument not in CONTROLS or args.value not in RESULTS:
        raise DemoError("control NAME %s, where NAME is one of: %s" % ("|".join(RESULTS), ", ".join(CONTROLS)))
    session.seen.setdefault("controls", {})[args.argument] = RESULTS[args.value]
    session.save()
    print("%s is now %s here. A bank sees it at the next 'heartbeat', or when it asks." % (args.argument, RESULTS[args.value]))


def heartbeat(session, args):
    minutes = args.due or 5
    record = {"reporting_period_start": stamp(now() - datetime.timedelta(minutes=minutes)),
              "reporting_period_end": stamp(now()), "next_due_at": stamp(now() + datetime.timedelta(minutes=minutes)),
              "records": [measured(*c) for c in controls(session.seen).items()]}
    for bank in session.connected(args.to):
        session.send(bank, "heartbeat", record)
        print("Heartbeat sent to %s; the next one is due within %d minutes" % (bank, minutes))


def incident(session, args):
    severity = (args.severity or "high").upper()
    if severity not in SEVERITIES:
        raise DemoError("--severity is one of: %s" % ", ".join(s.lower() for s in SEVERITIES))
    record = {"incident_id": "INC-" + secrets.token_hex(3).upper(), "update_type": "INITIAL", "severity": severity,
              "detected_at": stamp(now()), "nature": "UNAUTHORIZED_ACCESS", "personal_data_impacted": False,
              "containment_status": "INVESTIGATING", "contact_phone": "9%09d" % random.randrange(10 ** 9)}
    for bank in session.connected(args.to):
        session.send(bank, "incident", record)
        print("Incident %s (%s) sent to %s" % (record["incident_id"], severity, bank))


def inbox(session, args):
    if session.side != "b":
        raise DemoError("Nothing is sent to the vendor here. The banks' questions are answered by this node on its own.")
    latest, incidents = session.seen.setdefault("heartbeats", {}), session.seen.setdefault("incidents", [])
    session.arrivals("heartbeat", latest.__setitem__)
    session.arrivals("incident", lambda peer, record: incidents.append({"from": peer, "incident": record}))
    for peer in session.connected():
        beat = latest.get(peer)
        if not beat:
            print("%s  no heartbeat yet" % peer)
            continue
        late = stamp(now()) > beat["next_due_at"]
        print("%s  last heartbeat %s, next due %s  -> %s" % (peer, beat["reporting_period_end"], beat["next_due_at"],
                                                             "OVERDUE" if late else "on time"))
        for r in beat["records"]:
            print("      %-26s %s" % (r["control_id"], r["result"]))
    for item in incidents:
        i = item["incident"]
        print("%s  from %s  %s %s, %s, contact %s" % (i["incident_id"], item["from"], i["severity"], i["nature"],
                                                    i["containment_status"], i["contact_phone"]))


def ask(session, args):
    if args.argument not in CONTROLS:
        raise DemoError("ask one of: " + ", ".join(CONTROLS))
    for vendor in session.connected(args.to):
        reply = session.ask(vendor, "control", {"control_id": args.argument})
        print("%s answers: %s is %s" % (vendor, reply["control_id"], reply["result"]))


def answers(seen):
    stands = {name: {k: v for k, v in measured(name, result).items() if k != "source"}
              for name, result in controls(seen).items()}
    return {"control": {"key": "control_id", "answers": stands,
                        "default": {"control_id": "unknown", "result": "NOT_APPLICABLE"}}}


COMMANDS = {"inbox": (None, inbox), "ask": ("b", ask), "control": ("a", control), "heartbeat": ("a", heartbeat),
            "incident": ("a", incident)}
