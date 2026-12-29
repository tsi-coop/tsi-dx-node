#!/usr/bin/env python3
"""Tests "host", "invite" and "join" on one machine with three nodes, no tunnel and no outside service.

Stand-ins end TLS where Cloudflare would, as in loopback_test.py. Exits non-zero on any failure. --keep leaves the
nodes' containers for a look; --no-build uses the image already built.
"""
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

from kit.stack import DEMO_DIR, run
from kit.usecase import discover

WORK = DEMO_DIR / ".state-jointest"
PORT = 28191
URL = "http://127.0.0.1:%d" % PORT
NODES = {"a": ("BANK-NODE", 28192, 28452), "b": ("LENDER-NODE", 28193, 28453), "c": ("VENDOR-NODE", 28194, 28454)}
running, failures = {}, []


def env(side):
    _, port, sim = NODES[side]
    return dict(os.environ, DX_PARTNER_HOME=str(WORK / side), DX_PARTNER_PROJECT="dxjoin-" + side,
                DX_PARTNER_PORT=str(port), DX_SIM_DIR=str(WORK), DX_SIM_PORT=str(sim),
                DX_SIM_ALIAS="node-%s-server-1" % side, DX_REGISTRY_HOME=str(WORK / "registry"), DX_JOIN_PORT=str(PORT),
                DX_OPERATOR_URL=URL, DX_PARTNER_URL="https://node-%s-server-1" % side, DX_PARTNER_TICK="3",
                DX_PARTNER_SIM_KEYSTORE=str(WORK / "keystore.p12"),
                DX_PARTNER_SIM_KEYSTORE_AT="/var/lib/jetty/etc/keystore.p12")


def check(what, ok, detail=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else "\n" + detail[-3000:]), flush=True)
    if not ok:
        failures.append(what)


def partner(side, *args):
    result = subprocess.run([sys.executable, str(DEMO_DIR / "partner.py"), *args], env=env(side), capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


def start(side, *args):
    output = open(WORK / (side + ".log"), "a")
    running[side] = subprocess.Popen([sys.executable, str(DEMO_DIR / "partner.py"), *args], env=env(side),
                                     stdout=output, stderr=subprocess.STDOUT)


def text(side):
    return (WORK / (side + ".log")).read_text()


def wait_for(side, what, pattern, count=1, seconds=420):
    deadline = time.time() + seconds
    while time.time() < deadline and running[side].poll() is None:
        if len(re.findall(pattern, text(side))) >= count:
            return check(what, True)
        time.sleep(2)
    check(what, False, text(side))
    raise SystemExit(1)


def stop(side):
    process = running.pop(side)
    process.send_signal(signal.SIGINT)
    process.wait(timeout=60)


def invite(node_id, role):
    code, out = partner("a", "invite", node_id, "--role", role)
    link = re.search(r"partner\.py join (\S+)", out)
    check("invitation for %s" % node_id, code == 0 and bool(link), out)
    return link.group(1)


def status(path, data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(URL + path, data=data), timeout=15) as response:
            return response.status
    except urllib.error.HTTPError as e:
        return e.code


def stand_in_certificate():
    """The image's certificate names two nodes only, so this test brings its own, which every node trusts."""
    store = WORK / "keystore.p12"
    run(["keytool", "-genkeypair", "-alias", "sim", "-keyalg", "RSA", "-keysize", "2048", "-storetype", "PKCS12",
         "-keystore", str(store), "-storepass", "dev-p2p-tsi", "-dname", "CN=sim", "-validity", "2",
         "-ext", "SAN=" + ",".join("dns:node-%s-server-1" % s for s in NODES)])
    store.chmod(0o644)
    run(["openssl", "pkcs12", "-in", str(store), "-passin", "pass:dev-p2p-tsi", "-nodes", "-out", str(WORK / "sim.pem")])
    (WORK / "sim.conf").write_text(
        "server { listen 443 ssl; ssl_certificate /etc/nginx/sim.pem; ssl_certificate_key /etc/nginx/sim.pem;\n"
        "  client_max_body_size 20m; location / { proxy_pass http://proxy:8080; } }\n")


def tear_down():
    for side in list(running):
        stop(side)
    for side in NODES:
        if (WORK / side / "state.json").exists():
            partner(side, "reset")
    subprocess.run(["docker", "network", "rm", "dxdemo-loopback"], capture_output=True)
    shutil.rmtree(WORK, ignore_errors=True)


def main():
    cases = len(discover())
    done = r"with %s: DONE"
    tear_down()
    WORK.mkdir()
    try:
        if "--no-build" not in sys.argv:
            run(["mvn", "-q", "package", "-DskipTests"], cwd=DEMO_DIR.parent.parent)
            run(["docker", "build", "-q", "-t", "tsi-dx-node:demo", "."], cwd=DEMO_DIR.parent.parent)
        stand_in_certificate()
        run(["docker", "network", "create", "dxdemo-loopback"])
        start("a", "host", "--no-build")
        wait_for("a", "the first machine is ready", "Ready as BANK-NODE")

        link = invite("LENDER-NODE", "processor")
        start("b", "join", link, "--no-build")
        wait_for("b", "a processor joins and finishes every use case", done % "BANK-NODE", cases)
        wait_for("a", "and so does the bank", done % "LENDER-NODE", cases)

        check("the registry service serves no private file",
              all(status(p) == 404 for p in ("/", "/private/signer.key", "/../private/signer.key", "/join/" + "0" * 32)))
        check("a used invitation refuses another key", status(link[len(URL):], b'{"node_id":"LENDER-NODE","role":"DP"}') == 403)

        second = invite("VENDOR-NODE", "processor")
        start("c", "join", second, "--no-build")
        wait_for("c", "a third node joins and finishes every use case", done % "BANK-NODE", cases)
        wait_for("a", "and so does the bank", done % "VENDOR-NODE", cases)

        stop("b")
        start("b", "join", link, "--no-build")
        wait_for("b", "a restarted node rejoins with the same link", "Joined at", 2)
        partner("b", "demo")
        wait_for("b", "'demo' exchanges again", done % "BANK-NODE", 2 * cases)
        for side in running:
            check("no failed step on %s" % NODES[side][0], not re.search(r"  FAIL|FAILED", text(side)), text(side))
    finally:
        if "--keep" not in sys.argv:
            tear_down()
    print("==> " + ("%d check(s) FAILED" % len(failures) if failures else "all checks passed"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
