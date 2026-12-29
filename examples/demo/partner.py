#!/usr/bin/env python3
"""One partner's node, on the partner's own machine. See tunnel/README.md.

The demos between machines are run through loan.py, bgv.py and cyber.py, which choose the demo and call this.
Each has its own guide under feeds/. All three share:
  host [--node-id ID]     first machine: serve the registry and run its node
  invite ID               print the command a new node runs
  join LINK               new machine: start and join; leave running
  members                 who is in the network
  inbox                   what has arrived
  down | reset            stop and keep the data, or delete this demo from this machine

One step at a time:
  partner.py init --node-id ID --role fiduciary|processor --trust-root FILE
  partner.py up                          start the node (not reachable from outside)
  partner.py tunnel start|stop           make the peer addresses reachable from the internet, or stop
  partner.py card [--url https://host]   write the file to send to the registry operator
  partner.py fetch URL|FILE [--every S]  take the latest signed registry and load it
  partner.py contracts USE_CASE --as PARTY --peer ID    do this side's part of the agreements
  partner.py run USE_CASE --as PARTY --peer ID          send and ask what this party does
  partner.py inbox USE_CASE --as PARTY --peer ID        collect what the other party sent
  partner.py down | reset
"""
import argparse
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

from demo import describe
from kit.node import DemoError, Node, wait_until
from kit.stack import DEMO_DIR, EMAIL, Stack, run
from kit.usecase import Remote, UseCase, discover

KIND = os.environ.get("DX_DEMO_KIND", "loan")          # set by loan.py, bgv.py and cyber.py
SCRIPT = os.environ.get("DX_DEMO_SCRIPT", "./partner.py")
# What kit/loan.py, kit/bgv.py and kit/cyber.py offer besides "inbox".
FEED = ["send", "approve", "reject", "verify", "discrepancy", "unable", "withdraw", "ask", "heartbeat", "incident", "control"]
HOME = pathlib.Path(os.environ.get("DX_PARTNER_HOME", DEMO_DIR / ".state-partner")).resolve()
ROLES = {"fiduciary": "DF", "processor": "DP"}
NODE_ID = re.compile(r"^[A-Z0-9][A-Z0-9-]{2,40}$")


def log(text):
    print("==> " + text, flush=True)


class PartnerStack(Stack):
    state = HOME

    def __init__(self):
        for tool in ("docker", "openssl"):
            if not shutil.which(tool):
                raise DemoError("Required tool not found: " + tool)
        if not (HOME / "state.json").exists():
            raise DemoError("Run 'partner.py init' first")
        self.data = self._load()
        self.port = int(os.environ.get("DX_PARTNER_PORT", 28182))
        self.node = Node("me", self.data["node_id"], self.data["role"], "http://localhost:%d" % self.port,
                         self.data["node_id"].lower(), EMAIL, self.data["admin_password"])

    def compose(self, *args):
        d = self.data
        env = dict(os.environ, DX_PARTNER_IMAGE=self.image(), DX_PARTNER_DB_PASSWORD=d["db_password"],
                   DX_PARTNER_JWT=d["jwt"], DX_PARTNER_TOKEN=d["token_me"], DX_PARTNER_HOME=str(HOME),
                   DX_PARTNER_PORT=str(self.port))
        if env.get("DX_PARTNER_TUNNEL_TOKEN"):
            env["DX_PARTNER_TUNNEL_COMMAND"] = "tunnel --no-autoupdate run"
        files = [str(DEMO_DIR / "tunnel" / "docker-compose.yml")]
        if env.get("DX_SIM_DIR"):   # loopback_test.py
            files.append(str(DEMO_DIR / "tunnel" / "docker-compose.loopback.yml"))
        return run(["docker", "compose", *(x for f in files for x in ("-f", f)), *args], env=env)

    def up(self, log, build=True):
        if build and "DX_IMAGE" not in os.environ:
            log("Building %s from this checkout" % self.image())
            self.build()
        log("Starting the node (%s)" % self.image())
        (HOME / "answers").mkdir(exist_ok=True)   # made here so that the responder's mount is not root-owned
        self.compose("up", "-d")
        wait_until(lambda: self._answers(self.node), self.node.url, seconds=180, every=2)
        self._initialise("me", self.node)
        self._activate_identity("me", self.node)

    def card(self, url):
        if not url:
            found = re.findall(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", self.compose("--profile", "tunnel", "logs", "tunnel"))
            if not found:
                raise DemoError("No quick tunnel address yet. Start the tunnel, or give --url.")
            url = found[-1]
        match = re.fullmatch(r"https://([A-Za-z0-9.-]+(:[0-9]+)?)/?", url)
        if not match:
            raise DemoError("--url must be https://host, with no path")
        path = HOME / ("%s.card.json" % self.node.node_id)
        path.write_text(json.dumps({"node_id": self.node.node_id, "role": self.node.role, "fqdn": match.group(1),
                                    "certificate": (HOME / "node_me.pem").read_text()}, indent=2))
        return path, url

    def fetch(self, source):
        """Replaces the registry file and asks the node to load it. The node verifies the signature and the sequence."""
        if re.match(r"https?://", source):
            with urllib.request.urlopen(source, timeout=30) as response:
                issued = response.read(2_000_000)
        else:
            issued = pathlib.Path(source).read_bytes()
        target = HOME / "registry" / "registry.jws"
        if target.exists() and target.read_bytes() == issued:
            return "The registry has not changed"
        temporary = target.with_suffix(".tmp")
        temporary.write_bytes(issued)
        temporary.chmod(0o644)
        temporary.replace(target)

        def answer():
            self.node.try_admin("partners", "refresh_registry")
            status, body = self.node.try_admin("partners", "registry_status")
            return body if status == 200 and body.get("seq") else None

        import base64
        payload = issued.decode().split(".")[1]
        wanted = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["seq"]
        state = wait_until(lambda: (lambda s: s if s and s["seq"] == wanted else None)(answer()),
                           "the node to accept registry #%s (see its registry page for the reason)" % wanted, seconds=60)
        return "Loaded registry #%s: %s nodes, valid until %s" % (wanted, state.get("node_count"), state.get("valid_until"))


def init(args):
    if (HOME / "state.json").exists():
        raise DemoError("Already initialised in %s. 'partner.py reset' starts over." % HOME)
    if not NODE_ID.match(args.node_id or ""):
        raise DemoError("--node-id: 3 to 41 capital letters, digits and hyphens")
    if args.role not in ROLES or not args.trust_root:
        raise DemoError("init needs --role fiduciary|processor and --trust-root FILE (from the registry operator)")
    (HOME / "registry" / "profile").mkdir(parents=True)
    HOME.chmod(0o755)
    shutil.copytree(DEMO_DIR / "tunnel" / "profile", HOME / "registry" / "profile", dirs_exist_ok=True)
    shutil.copyfile(args.trust_root, HOME / "registry" / "trust-root.json")
    for path in (HOME / "registry").rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    path = HOME / "state.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps({
        "node_id": args.node_id, "role": ROLES[args.role], "admin_password": "Aa1!" + secrets.token_hex(12),
        "db_password": secrets.token_hex(16), "jwt": secrets.token_hex(32), "token_me": secrets.token_hex(32), "keys": {}}))


def registry_tunnel():
    """The container that makes "partner.py host" reachable; there is one only on the first machine."""
    return os.environ.get("DX_PARTNER_PROJECT", "dxpartner") + "-registry-tunnel"


def close_registry_tunnel():
    subprocess.run(["docker", "rm", "-f", registry_tunnel()], capture_output=True)


def forget_registry():
    """On the first machine, the registry "host" made goes with its node, so that the next start is a clean one."""
    import registry
    if (registry.PRIVATE / "url").exists():   # written by "host" only, never by a registry operator
        shutil.rmtree(registry.HOME)
        log("The registry is deleted too. Every other machine of this demo needs 'reset' before it joins again.")


def use_case(stack, args):
    if args.argument not in discover():
        raise DemoError("Name a use case: " + ", ".join(discover()))
    spec = json.loads((DEMO_DIR / args.argument / "usecase.json").read_text())
    if args.party not in spec["parties"] or not NODE_ID.match(args.peer or ""):
        raise DemoError("Needs --as %s and --peer NODE-ID" % "|".join(spec["parties"]))
    role = {"a": "DF", "b": "DP"}[spec["parties"][args.party]]
    if role != stack.node.role:
        raise DemoError("The %s in this use case needs a %s node; this node is %s" % (args.party, role, stack.node.role))
    parties = {p: stack.node if p == args.party else Remote(args.peer) for p in spec["parties"]}
    case = UseCase(stack, args.argument, parties)
    waiting = case.set_up()
    stack.save()
    return case, waiting


def play(case, steps):
    """Runs the steps and returns how many failed."""
    failed = 0
    for step in steps:
        try:
            result = case.run_step(step)
            print("  PASS  " + step["label"])
            if result["action"] == "send" and "refused" not in result and "arrived" not in result:
                result = {"action": "note", "note": "Delivered. The other organisation sees it with 'inbox'."}
            for line in describe(result):
                print("          " + line)
        except (DemoError, KeyError) as e:
            failed += 1
            print("  FAIL  %s\n          %s" % (step["label"], e))
    return failed


def steps_of(case, party):
    """This party's sends and questions. Suspension needs the registry operator, so those steps are left out."""
    suspended, mine = False, []
    for step in case.spec["steps"]:
        suspended = step["action"] == "suspend" or (suspended and step["action"] != "reinstate")
        if not suspended and step["action"] in ("send", "ask") and step["by"] == party:
            mine.append(step)
    return mine


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["host", "invite", "join", "members", *FEED, "init", "up", "tunnel", "card", "fetch", "contracts", "run", "inbox", "down", "reset"])
    parser.add_argument("argument", nargs="?")
    parser.add_argument("value", nargs="?")
    parser.add_argument("--to")
    parser.add_argument("--severity")
    parser.add_argument("--due", type=int)
    parser.add_argument("--node-id")
    parser.add_argument("--role")
    parser.add_argument("--trust-root")
    parser.add_argument("--url")
    parser.add_argument("--every", type=int)
    parser.add_argument("--as", dest="party")
    parser.add_argument("--peer")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--with", dest="with_", action="append")
    parser.add_argument("--amount", type=int)
    parser.add_argument("--name")
    parser.add_argument("--reason")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    try:
        if args.command in ("host", "invite", "join", "members"):
            from kit import network
            getattr(network, args.command)(args)
            return 0
        # "inbox USE_CASE" is the older, one-step-at-a-time command below; "inbox" alone reads the demo's feed.
        if args.command in FEED or (args.command == "inbox" and not args.argument):
            from kit import feed
            feed.command(args)
            return 0
        if args.command == "init":
            init(args)
            log("Initialised in %s. Next: partner.py up" % HOME)
            return 0
        if args.command in ("down", "reset") and not (HOME / "state.json").exists():
            close_registry_tunnel()
            log("No node of this demo is here; nothing to remove")
            if args.command == "reset":
                forget_registry()
            return 0
        stack = PartnerStack()
        if args.command == "up":
            stack.up(log, build=not args.no_build)
            log("Ready. Console on this machine: %s (sign-in %s, password in %s)" % (stack.node.url, EMAIL, HOME / "state.json"))
        elif args.command == "tunnel":
            if args.argument == "start":
                stack.compose("--profile", "tunnel", "up", "-d", "tunnel")
                log("The tunnel is starting. Anyone who knows its address can now send requests to this node's two peer "
                    "addresses. 'partner.py tunnel stop' closes it.")
            elif args.argument == "stop":
                stack.compose("--profile", "tunnel", "rm", "-sf", "tunnel")
                close_registry_tunnel()
                log("Tunnel closed")
            else:
                raise DemoError("tunnel start or tunnel stop")
        elif args.command == "card":
            path, url = stack.card(args.url)
            log("Send %s to the registry operator (address %s)" % (path, url))
        elif args.command == "fetch":
            if not args.argument:
                raise DemoError("Give the registry's URL or file")
            while True:
                try:
                    log(stack.fetch(args.argument))
                except (DemoError, OSError, ValueError, IndexError, KeyError) as e:
                    if not args.every:
                        raise
                    log("Could not update the registry, will retry: %s" % e)
                if not args.every:
                    break
                time.sleep(args.every)
        elif args.command == "contracts":
            case, waiting = use_case(stack, args)
            for line in waiting:
                print("  waiting  " + line)
            log("%d still waiting" % len(waiting) if waiting else "All of this side's agreements are in place")
        elif args.command == "run":
            case, _ = use_case(stack, args)
            return 1 if play(case, steps_of(case, args.party)) else 0
        elif args.command == "inbox":
            case, _ = use_case(stack, args)
            for step, record in case.inbox():
                print("  received  %s\n            %s" % (step["label"], json.dumps(record)))
            # Comparisons this party makes on what it has received so far.
            ready = [s for s in case.spec["steps"] if s.get("by") == args.party and s["action"] in ("reconcile", "overdue")]
            return 1 if play(case, [s for s in ready if all(
                i in case.arrived for i in ([s["received_in"]] if s["action"] == "reconcile" else s["received_in"]))]) else 0
        else:
            close_registry_tunnel()
            stack.compose("--profile", "tunnel", "down", *(["-v"] if args.command == "reset" else []))
            if args.command == "reset":
                shutil.rmtree(HOME)
                forget_registry()
        return 0
    except (DemoError, OSError) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
