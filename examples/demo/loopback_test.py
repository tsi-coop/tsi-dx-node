#!/usr/bin/env python3
"""Tests the partner kit on one machine, with no tunnel and no outside service (TEST-001).

Two partner nodes, each with its own folder and login, trade through their filtering proxies over HTTPS, using the
same commands a partner types. Exits non-zero on any failure. Add --keep to leave the two nodes running.
"""
import functools
import http.server
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.request

from kit.stack import DEMO_DIR, run
from kit.usecase import discover

WORK = DEMO_DIR / ".state-loopback"
SIDES = {"a": {"id": "TEST-FIDUCIARY", "role": "fiduciary", "port": 28182, "sim": 28443},
         "b": {"id": "TEST-PROCESSOR", "role": "processor", "port": 28183, "sim": 28444}}
failures = []


def check(what, ok, detail=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else "\n" + detail[-1500:]), flush=True)
    if not ok:
        failures.append(what)


def env(side):
    s = SIDES[side]
    return dict(os.environ, DX_PARTNER_HOME=str(WORK / side), DX_PARTNER_PROJECT="dxpartner-" + side,
                DX_PARTNER_PORT=str(s["port"]), DX_SIM_DIR=str(WORK), DX_SIM_PORT=str(s["sim"]),
                DX_SIM_ALIAS="node-%s-server-1" % side, DX_REGISTRY_HOME=str(WORK / "registry"))


def script(name, side, *args, expect=0, what=None):
    result = subprocess.run([sys.executable, str(DEMO_DIR / name), *args], env=env(side), capture_output=True, text=True)
    output = result.stdout + result.stderr
    if what or result.returncode != expect:
        check(what or "%s %s" % (name, " ".join(args)), result.returncode == expect, output)
    return output


def partner(side, *args, **kwargs):
    return script("partner.py", side, *args, **kwargs)


def registry(*args):
    return script("registry.py", "a", *args)


def publish_and_fetch(source=None):
    """Partners fetch the snapshot by URL the first time, and from the file after that."""
    registry("publish")
    for side in SIDES:
        partner(side, "fetch", source or str(WORK / "registry" / "public" / "registry.jws"))


def fetch_over_http():
    """The operator hosts public/ on a web server; this one listens on this machine only."""
    serve = functools.partial(Quiet, directory=str(WORK / "registry" / "public"))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), serve) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        publish_and_fetch("http://127.0.0.1:%d/registry.jws" % server.server_address[1])
        server.shutdown()


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def status(side, method, path, headers=None, body=None):
    """What a stranger on the internet would get from a partner's tunnel address."""
    context = ssl.create_default_context(cafile=str(WORK / "sim.pem"))
    request = urllib.request.Request("https://localhost:%d%s" % (SIDES[side]["sim"], path), method=method,
                                     data=body.encode() if body else None, headers=headers or {})
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as response:
            return response.status
    except urllib.error.HTTPError as e:
        return e.code


def certificate():
    """The image's development certificate, for the stand-in tunnel. The nodes already trust it."""
    store = WORK / "keystore.p12"
    store.write_bytes(subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", os.environ.get("DX_IMAGE", "tsi-dx-node:demo"),
                                      "/var/lib/jetty/etc/keystore.p12"], capture_output=True, check=True).stdout)
    run(["openssl", "pkcs12", "-in", str(store), "-passin", "pass:dev-p2p-tsi", "-nodes", "-out", str(WORK / "sim.pem")])
    (WORK / "sim.conf").write_text(
        "server { listen 443 ssl; ssl_certificate /etc/nginx/sim.pem; ssl_certificate_key /etc/nginx/sim.pem;\n"
        "  client_max_body_size 20m; location / { proxy_pass http://proxy:8080; } }\n")


def tear_down():
    for side in SIDES:
        if (WORK / side / "state.json").exists():
            partner(side, "reset")
    subprocess.run(["docker", "network", "rm", "dxdemo-loopback"], capture_output=True)
    shutil.rmtree(WORK, ignore_errors=True)


def use_cases():
    for name in discover():
        print("==> " + name)
        parties = json.loads((DEMO_DIR / name / "usecase.json").read_text())["parties"]
        party = {node: p for p, node in parties.items()}
        flags = {side: ["--as", party[side], "--peer", SIDES["b" if side == "a" else "a"]["id"]] for side in SIDES}
        # Each side authors the contracts it receives, then accepts the other's invitations.
        for side in "aba":
            out = partner(side, "contracts", name, *flags[side])
        check("agreements in place on both sides", "All of this side's agreements" in out
              and "All of this side's agreements" in partner("b", "contracts", name, *flags["b"]), out)
        partner("a", "run", name, *flags["a"], what="%s sends and asks" % party["a"])
        partner("b", "run", name, *flags["b"], what="%s sends and asks" % party["b"])
        for side in SIDES:
            out = partner(side, "inbox", name, *flags[side], what="%s reads what arrived" % party[side])
            print("\n".join("        " + line.strip() for line in out.splitlines() if line.strip().startswith(("received  ", "Mismatch", "Sent "))))


def main():
    tear_down()
    WORK.mkdir()
    try:
        if "DX_IMAGE" not in os.environ and "--no-build" not in sys.argv:
            print("==> Building the image")
            run(["mvn", "-q", "package", "-DskipTests"], cwd=DEMO_DIR.parent.parent)
            run(["docker", "build", "-q", "-t", "tsi-dx-node:demo", "."], cwd=DEMO_DIR.parent.parent)
        certificate()
        run(["docker", "network", "create", "dxdemo-loopback"])
        print("==> Registry and two partner nodes")
        registry("init")
        for side, s in SIDES.items():
            partner(side, "init", "--node-id", s["id"], "--role", s["role"],
                    "--trust-root", str(WORK / "registry" / "public" / "trust-root.json"))
            partner(side, "up", "--no-build", what="node %s starts" % side)
            partner(side, "card", "--url", "https://node-%s-server-1" % side)
            registry("add", str(WORK / side / ("%s.card.json" % s["id"])))
        registry("pair", SIDES["a"]["id"], SIDES["b"]["id"])
        fetch_over_http()
        if failures:
            return 1
        use_cases()

        print("==> What the tunnel address lets through (DEMO-001)")
        peer = {"X-DX-P2P-HANDSHAKE": "DX-P2P-PROTOCOL-V1", "Content-Type": "application/json"}
        listing = json.dumps({"_func": "list_contracts"})
        for path in ("/", "/index.html", "/dashboard.html", "/api/admin/login", "/api/admin/partners", "/api/admin/registeradmin",
                     "/api/client/dx", "/api/admin/contracts/../login"):
            code = status("a", "POST", path, peer, listing)
            check("POST %s is not forwarded" % path, code == 404, "got %s" % code)
        for path in ("/api/admin/contracts", "/api/admin/transfers"):
            code = status("a", "GET", path, peer)
            check("GET %s is refused" % path, code == 405, "got %s" % code)
            code = status("a", "POST", path, {"Content-Type": "application/json"}, listing)
            check("POST %s without the peer header is refused" % path, code == 403, "got %s" % code)
            code = status("a", "POST", path, peer, listing)
            check("POST %s with the header but no signature is refused by the node" % path, code == 401, "got %s" % code)
        config = json.loads(run(["docker", "compose", "-f", str(DEMO_DIR / "tunnel" / "docker-compose.yml"), "--profile", "tunnel",
                                 "config", "--format", "json"], env=dict(env("a"), DX_PARTNER_IMAGE="x",
                                 DX_PARTNER_DB_PASSWORD="x", DX_PARTNER_JWT="x", DX_PARTNER_TOKEN="x")))["services"]
        check("the tunnel shares a network with the proxy only",
              set(config["tunnel"]["networks"]) == {"edge"} and "edge" not in config["node"]["networks"]
              and "edge" not in config["db"]["networks"])

        print("==> Suspension by the registry operator")
        name = discover()[0]
        parties = json.loads((DEMO_DIR / name / "usecase.json").read_text())["parties"]
        by_b = next(p for p, node in parties.items() if node == "b")
        flags = ["--as", by_b, "--peer", SIDES["a"]["id"]]
        registry("suspend", SIDES["b"]["id"])
        publish_and_fetch()
        out = partner("b", "run", name, *flags, expect=1, what="a suspended partner's sends fail")
        check("because it is not an active partner", "not active" in out or "SUSPENDED" in out, out)
        registry("reinstate", SIDES["b"]["id"])
        publish_and_fetch()
        partner("b", "run", name, *flags, what="and succeed again once reinstated")
    finally:
        if "--keep" not in sys.argv:
            tear_down()
    print("==> " + ("%d check(s) FAILED" % len(failures) if failures else "all checks passed"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
