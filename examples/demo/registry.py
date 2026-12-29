#!/usr/bin/env python3
"""The demo registry publisher, run by the registry operator (TSICOOP). Needs python3 and openssl only.

  registry.py init                      make the demo signing key and its trust-root.json
  registry.py add CARD                  take a partner's card (--replace for a new key or role)
  registry.py pair FIDUCIARY PROCESSOR  let the two exchange
  registry.py suspend|reinstate ID
  registry.py list
  registry.py publish [--valid S] [--every S]   sign a snapshot into public/registry.jws

The signing key is for the demo and MUST NOT be used for anything else (DEMO-003). The snapshot says "test", so a node
in production mode refuses it. Host the public/ folder anywhere partners can fetch it; keep private/ to yourself.
"""
import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

HOME = pathlib.Path(os.environ.get("DX_REGISTRY_HOME", pathlib.Path(__file__).resolve().parent / ".state-registry")).resolve()
PRIVATE, PUBLIC = HOME / "private", HOME / "public"
CM_ID = "IN-DPB-CM-0014"   # a placeholder consent manager: every fiduciary must name one, and it need not run
KID = "registry-demo-1"


class Refused(Exception):
    pass


def openssl(*args, data=None):
    result = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if result.returncode:
        raise Refused("openssl failed: " + result.stderr.decode()[-500:])
    return result.stdout


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def ec_jwk(certificate):
    der = openssl("pkey", "-pubin", "-outform", "DER", data=openssl("x509", "-pubkey", "-noout", data=certificate.encode()))
    if len(der) != 91 or der[-65] != 4:   # an uncompressed P-256 SubjectPublicKeyInfo
        raise Refused("The certificate's key is not EC P-256")
    return {"kty": "EC", "crv": "P-256", "x": b64(der[-64:-32]), "y": b64(der[-32:])}


def ed25519_public(key_file, kid):
    der = openssl("pkey", "-in", str(key_file), "-pubout", "-outform", "DER")
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(der[-32:])}


def new_ed25519(path):
    path.touch(mode=0o600)
    openssl("genpkey", "-algorithm", "ED25519", "-out", str(path))


def throwaway_public(kind, kid):
    """A public key nobody holds the private half of, for registry fields the demo never uses."""
    with tempfile.TemporaryDirectory() as folder:
        key = pathlib.Path(folder) / "key"
        if kind == "ed25519":
            new_ed25519(key)
            return ed25519_public(key, kid)
        cert = openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                       "-keyout", str(key), "-subj", "/CN=placeholder", "-days", "1")
        return ec_jwk(cert.decode())


def load():
    path = PRIVATE / "members.json"
    if not path.exists():
        raise Refused("Run 'registry.py init' first")
    return json.loads(path.read_text())


def save(data):
    (PRIVATE / "members.json").write_text(json.dumps(data, indent=2))


@contextlib.contextmanager
def locked():
    """One change at a time: "partner.py host" and the commands typed beside it share this folder."""
    with open(PRIVATE / "lock", "w") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def init():
    if (PRIVATE / "signer.key").exists():
        raise Refused("Already initialised in %s" % HOME)
    PRIVATE.mkdir(parents=True, mode=0o700)
    PUBLIC.mkdir()
    new_ed25519(PRIVATE / "signer.key")
    (PUBLIC / "trust-root.json").write_text(json.dumps({"keys": [ed25519_public(PRIVATE / "signer.key", KID)]}))
    save({"cm": {"transport": throwaway_public("ec", None), "artefact": throwaway_public("ed25519", "test-cm")},
          "members": {}})


def add(card_file, replace):
    add_card(json.loads(pathlib.Path(card_file).read_text()), replace)


def add_card(card, replace):
    data = load()
    node_id, role, fqdn = str(card.get("node_id")), card.get("role"), str(card.get("fqdn"))
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{2,40}", node_id) or node_id == "CM-DEMO":
        raise Refused("Unusable node_id")
    if role not in ("DF", "DP"):
        raise Refused("role must be DF or DP")
    if not re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?", fqdn):
        raise Refused("fqdn must be a host, with an optional port")
    key = ec_jwk(str(card.get("certificate")))
    old = data["members"].get(node_id)
    if old and (old["transport"] != key or old["role"] != role) and not replace:
        raise Refused("%s is already listed with another key or role. Confirm with the partner, then use --replace." % node_id)
    member = old or {"processors": [], "status": "ACTIVE",
                     "artefact": throwaway_public("ed25519", "test-" + node_id.lower())}
    if old and old["role"] != role:
        member["processors"] = []
        for other in data["members"].values():
            other["processors"] = [p for p in other["processors"] if p != node_id]
    member.update(role=role, fqdn=fqdn, transport=key)
    data["members"][node_id] = member
    save(data)
    fingerprint = hashlib.sha256(compact(key)).hexdigest()[:16]
    print("%s %s at %s, key %s. Check the key with the partner by another route." % (role, node_id, fqdn, fingerprint))


def member(data, node_id, role=None):
    found = data["members"].get(node_id)
    if not found or (role and found["role"] != role):
        raise Refused("No %s called %s" % (role or "member", node_id))
    return found


def pair(fiduciary, processor):
    data = load()
    processors = member(data, fiduciary, "DF")["processors"]
    member(data, processor, "DP")
    if processor not in processors:
        processors.append(processor)
    save(data)


def set_status(node_id, status):
    data = load()
    member(data, node_id)["status"] = status
    save(data)


def publish(valid):
    if not 60 <= valid <= 24 * 3600:
        raise Refused("--valid must be between 60 seconds and 24 hours")
    data = load()
    now = int(time.time())
    seq = max(now, data.get("seq", 0) + 1)
    cm = data["cm"]
    nodes = [{"node_id": "CM-DEMO", "role": "CM", "fqdn": "cm.example.invalid", "status": "ACTIVE",
              "transport_public_key": cm["transport"], "artefact_jwks": {"keys": [cm["artefact"]]},
              "profile_versions": ["1"], "cm_id": CM_ID, "domain": "cm.example.invalid"}]
    for node_id, m in sorted(data["members"].items()):
        node = {"node_id": node_id, "role": m["role"], "fqdn": m["fqdn"], "status": m["status"],
                "transport_public_key": m["transport"], "artefact_jwks": {"keys": [m["artefact"]]}, "profile_versions": ["1"]}
        if m["role"] == "DF":
            node.update(intermediary_cm_id=CM_ID, declared_processors=m["processors"])
        nodes.append(node)
    payload = {"iss": "https://registry.demo.invalid", "iat": now, "valid_until": now + valid, "seq": seq,
               "environment": "test", "entries": [{"cm_id": CM_ID, "domain": "cm.example.invalid", "status": "ACTIVE"}],
               "nodes": nodes}
    signed = b64(compact({"alg": "EdDSA", "kid": KID, "typ": "dpdp-registry+jwt"})) + "." + b64(compact(payload))
    with tempfile.NamedTemporaryFile() as message:
        message.write(signed.encode())
        message.flush()
        signature = openssl("pkeyutl", "-sign", "-inkey", str(PRIVATE / "signer.key"), "-rawin", "-in", message.name)
    temporary = PUBLIC / "registry.tmp"
    temporary.write_text(signed + "." + b64(signature))
    temporary.replace(PUBLIC / "registry.jws")
    data["seq"] = seq
    save(data)
    print("Published #%d: %d partners, valid %d minutes, %s" % (seq, len(data["members"]), valid // 60, PUBLIC / "registry.jws"),
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["init", "add", "pair", "suspend", "reinstate", "list", "publish"])
    parser.add_argument("arguments", nargs="*")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--valid", type=int, default=3600)
    parser.add_argument("--every", type=int)
    args = parser.parse_args()
    wanted = {"add": 1, "pair": 2, "suspend": 1, "reinstate": 1}.get(args.command, 0)
    if len(args.arguments) != wanted:
        parser.error("%s takes %d argument(s)" % (args.command, wanted))
    try:
        if args.command == "init":
            init()
            print("Give each partner %s by a route they trust." % (PUBLIC / "trust-root.json"))
            return 0
        if args.command == "publish":
            while True:
                with locked():
                    publish(args.valid)
                if not args.every:
                    return 0
                time.sleep(args.every)
        load()   # says to run init first
        with locked():
            run_command(args)
    except (Refused, OSError, ValueError) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


def run_command(args):
    if args.command == "add":
        add(args.arguments[0], args.replace)
    elif args.command == "pair":
        pair(*args.arguments)
    elif args.command in ("suspend", "reinstate"):
        set_status(args.arguments[0], "SUSPENDED" if args.command == "suspend" else "ACTIVE")
        print("Publish to make it take effect.")
    else:
        for node_id, m in sorted(load()["members"].items()):
            print(node_id, m["role"], m["status"], m["fqdn"], "processors: " + ",".join(m["processors"]) if m["processors"] else "")


if __name__ == "__main__":
    sys.exit(main())
