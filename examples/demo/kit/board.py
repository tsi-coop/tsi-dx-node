"""A dashboard from a heartbeat, worked out by the organisation that receives it. The node plays no part in this.

The catalogue names the areas and controls expected. A control that fails, that is past its "valid_until", or that the
heartbeat leaves out is never shown as OK. Times are compared as text, so all of them use one ISO-8601 UTC form.
"""

WORST = ["FAILING", "NOT CHECKED", "PARTIAL", "OK", "NOT APPLICABLE"]
HOW = {"TOOL_MEASURED": "automated", "SELF_DECLARED": "self-declared", "AUDITED": "audited"}


def status(record, as_of):
    if record is None:
        return "NOT CHECKED"
    if record["result"] == "FAIL":   # an old failure is still a failure
        return "FAILING"
    if record["valid_until"] < as_of:
        return "NOT CHECKED"
    return {"PASS": "OK", "PARTIAL": "PARTIAL", "NOT_APPLICABLE": "NOT APPLICABLE"}[record["result"]]


def build(catalogue, heartbeat, as_of):
    records = {r["control_id"]: r for r in heartbeat["records"]}
    listed = {c["id"] for a in catalogue["areas"] for c in a["controls"]}
    other = [{"id": i, "name": i} for i in records if i not in listed]
    areas, totals = [], {}
    for area in catalogue["areas"] + ([{"name": "Not in the agreed list", "controls": other}] if other else []):
        controls = []
        for c in area["controls"]:
            r = records.get(c["id"])
            state = status(r, as_of)
            totals[state] = totals.get(state, 0) + 1
            r = r or {}
            controls.append({"name": c["name"], "status": state, "checked": r.get("observed_at"),
                             "how": HOW.get(r.get("source"), ""),
                             **{k: r[k] for k in ("failing_since", "fix_due", "note") if k in r and state != "OK"}})
        states = [c["status"] for c in controls]
        areas.append({"name": area["name"], "status": min(states, key=WORST.index), "ok": states.count("OK"),
                      "total": len(states) - states.count("NOT APPLICABLE"), "controls": controls})
    counts = {"failing": totals.get("FAILING", 0), "not_checked": totals.get("NOT CHECKED", 0),
              "partial": totals.get("PARTIAL", 0), "working": totals.get("OK", 0)}
    if as_of > heartbeat["next_due_at"]:
        overall = "NO HEARTBEAT"
    elif counts["failing"] or counts["not_checked"] or counts["partial"]:
        overall = "ATTENTION NEEDED"
    else:
        overall = "ALL WORKING"
    return {"vendor": catalogue["vendor"], "service": catalogue["service"], "sent": heartbeat["reporting_period_end"],
            "next_due": heartbeat["next_due_at"], "as_of": as_of, "overall": overall, "counts": counts, "areas": areas}


def lines(board):
    """The dashboard as text: every area, and only the controls that need attention."""
    c = board["counts"]
    out = ["%s: %d failing, %d not checked, %d working" % (board["overall"], c["failing"], c["not_checked"], c["working"])]
    for area in board["areas"]:
        out.append("  %-25s %-12s %d of %d" % (area["name"], area["status"], area["ok"], area["total"]))
        out += ["      %s: %s" % (x["name"], x["status"]) for x in area["controls"]
                if x["status"] not in ("OK", "NOT APPLICABLE")]
    return out
