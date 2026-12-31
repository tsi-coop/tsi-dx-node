#!/usr/bin/env python3
"""Partner demo: two nodes on this machine, and one script per use case folder.

  ./demo.py run [use case ...]   start the nodes if needed and run the use cases (default: all); exit 1 on any failure
  ./demo.py screens              start the nodes with contracts ready and serve the screens (this machine only)
  ./demo.py up                   start the nodes with contracts ready
  ./demo.py down                 stop them, keep their data
  ./demo.py reset                stop them and delete their data and generated secrets
  --no-build                     use the image already built
"""
import argparse
import json
import sys

from kit import board
from kit.node import DemoError
from kit.screens import serve
from kit.stack import Stack
from kit.usecase import UseCase, discover


def log(text):
    print("==> " + text, flush=True)


def describe(result):
    """A step's result as lines of text."""
    if "board" in result:
        return board.lines(result["board"])
    if "refused" in result:
        return ["Refused: " + result["refused"]["reason"]]
    if result["action"] == "send":
        return ["Sent:    " + json.dumps(result["sent"]), "Arrived: " + json.dumps(result["arrived"])]
    if result["action"] == "ask":
        return ["Asked:  " + json.dumps(result["sent"]), "Answer: " + json.dumps(result["reply"])]
    if result["action"] == "reconcile":
        return ["%d records match" % result["matched"]] + [
            "Mismatch %s: %s" % (r["key"], r["problem"]) for r in result["rows"] if r["problem"]]
    if result["action"] == "overdue":
        return ["As of " + result["as_of"]] + [
            "Sent %s, next due %s: %s" % (r["at"], r["due"], r["outcome"]) for r in result["rows"]]
    return [result["note"]]


def run_use_case(case):
    """Runs every step; returns the labels of the failed ones."""
    log(case.spec["title"])
    case.set_up()
    failed = []
    try:
        for step in case.spec["steps"]:
            try:
                lines = describe(case.run_step(step))
                print("  PASS  " + step["label"])
                for line in lines:
                    print("          " + line)
            except (DemoError, KeyError) as e:
                failed.append(step["label"])
                print("  FAIL  %s\n          %s" % (step["label"], e))
            sys.stdout.flush()
    finally:
        if any(s["action"] == "suspend" for s in case.spec["steps"]):
            case.stack.publish_registry()   # never leave a partner suspended
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["run", "screens", "up", "down", "reset"])
    parser.add_argument("use_cases", nargs="*")
    parser.add_argument("--no-build", action="store_true")
    args = parser.parse_args()
    names = args.use_cases or discover()
    unknown = set(names) - set(discover())
    if unknown:
        parser.error("no such use case: %s (found: %s)" % (", ".join(unknown), ", ".join(discover())))
    try:
        stack = Stack()
        if args.command in ("down", "reset"):
            stack.down(volumes=args.command == "reset")
            return 0
        stack.up(log, build=not args.no_build)
        if args.command == "screens":
            serve(stack, log)
            return 0
        if args.command == "up":
            for name in names:
                UseCase(stack, name).set_up()
            log("Ready. Consoles: %s and %s (sign-in: %s, password in .state/state.json)"
                % (stack.nodes["a"].url, stack.nodes["b"].url, stack.nodes["a"].email))
            return 0
        failed = {name: run_use_case(UseCase(stack, name)) for name in names}
    except DemoError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    for name, steps in failed.items():
        log("%s: %s" % (name, "%d step(s) FAILED" % len(steps) if steps else "all steps passed"))
    return 1 if any(failed.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
