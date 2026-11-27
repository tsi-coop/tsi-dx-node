#!/usr/bin/env bash
# Step 2 - Node identity and registry.
#
#   1. Generates an EC P-256 private key and self-signed certificate per node (CN = the node's hostname).
#   2. Activates each certificate on its node         (import_node_certificate).
#   3. Writes the signed registry, the trust root and the profile for this local run (dev helper, see below).
#   4. Asks both nodes to refresh the registry now    (refresh_registry).
#   5. Waits until each node lists the other as an Active partner.
#
# There is no partner handshake in v0.4. A node trusts the other nodes listed in the signed registry, and nothing
# else. In this local run the registry lists Node A (fiduciary, DF) with Node B as its declared processor (DP),
# and a placeholder consent manager that a fiduciary must name as its intermediary.
#
# The registry is made by org.tsicoop.dxnode.devtools.DevRegistryTool, a development helper in the test sources
# (needs Maven and the repository). It is NOT the registry used in conformance, and the snapshot is valid for 24
# hours: re-run this script to issue a fresh one.
#
# Keys and certificates are kept in STATE_DIR and reused on re-run. Self-signed certificates are for evaluation.
#
# Requires: curl, jq, openssl, mvn. Run 01-node-setup.sh first, with the stack up (stack.sh up).
#
# Usage:  ./02-identity-and-registry.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
command -v mvn >/dev/null 2>&1 || die "Required tool not found: mvn (it runs the development registry helper)"
ROOT="$(cd "$EXAMPLES_DIR/../.." && pwd)"
REGISTRY_DIR="$STATE_DIR/registry"

make_identity() {   # label host
  local label="$1" host="$2" key="$STATE_DIR/node_$1.key" crt="$STATE_DIR/node_$1.pem"
  if [ -s "$key" ] && [ -s "$crt" ]; then
    if openssl pkey -in "$key" -text -noout 2>/dev/null | grep -q "prime256v1\|P-256"; then
      ok "Reusing identity for Node ${label^^} ($host)"; return
    fi
    warn "The saved identity for Node ${label^^} is not EC P-256 (left over from an earlier version); making a new one"
  fi
  # EC P-256 is the transport key type the registry lists. The backend requires PKCS#8 private keys.
  openssl ecparam -name prime256v1 -genkey -noout -out "$STATE_DIR/node_$label.raw" 2>/dev/null || die "openssl key generation failed"
  openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt -in "$STATE_DIR/node_$label.raw" -out "$key"
  rm -f "$STATE_DIR/node_$label.raw"
  openssl req -new -x509 -key "$key" -out "$crt" -days 365 -subj "/CN=$host/O=TSI DX Node Example" \
    || die "openssl certificate generation failed"
  ok "Generated EC P-256 key and certificate for Node ${label^^} (CN=$host)"
}

activate() {        # label url token
  admin "$2" "$3" node "$(jq -n --rawfile c "$STATE_DIR/node_$1.pem" --rawfile k "$STATE_DIR/node_$1.key" \
    '{_func:"import_node_certificate",certificate_pem:$c,private_key_pem:$k}')"
  ok "Node ${1^^}: $(printf '%s' "$RESP" | jq -r .message)"
}

step "Generate identities"
make_identity a "$NODE_A_HOST"
make_identity b "$NODE_B_HOST"

TOKEN_A="$(login "$NODE_A_URL")" || exit 1; TOKEN_B="$(login "$NODE_B_URL")" || exit 1

step "Activate certificates"
activate a "$NODE_A_URL" "$TOKEN_A"
activate b "$NODE_B_URL" "$TOKEN_B"

step "Write the registry, trust root and profile (development helper)"
mkdir -p "$REGISTRY_DIR"
( cd "$ROOT" && mvn -q test-compile org.codehaus.mojo:exec-maven-plugin:3.2.0:java \
    -Dexec.classpathScope=test -Dexec.mainClass=org.tsicoop.dxnode.devtools.DevRegistryTool \
    -Dexec.args="$REGISTRY_DIR $NODE_A_ID $NODE_A_HOST:$P2P_PORT $STATE_DIR/node_a.pem $NODE_B_ID $NODE_B_HOST:$P2P_PORT $STATE_DIR/node_b.pem" ) \
  || die "The registry helper failed (see the Maven output above)"
chmod -R a+rX "$REGISTRY_DIR"
ok "Registry written to $REGISTRY_DIR (valid 24 hours)"

step "Refresh the registry on both nodes"
# A node builds its registry runtime on its next poll after the files appear, so early calls may be refused (503).
# post_json is used so those answers are tolerated and retried; admin would stop the script.
registry_call() {   # url token func
  post_json "$1/api/admin/partners" "{\"_func\":\"$3\"}" "Authorization: Bearer $2"
}
registry_ready() {   # url token peer_node_id
  registry_call "$1" "$2" refresh_registry
  registry_call "$1" "$2" list_partners
  [ "$CODE" = 200 ] && [ "$(printf '%s' "$RESP" | jq -r --arg n "$3" '.[]|select(.node_id==$n)|.status' 2>/dev/null)" = "Active" ]
}
node_status() { registry_call "$1" "$2" registry_status; printf '%s' "$RESP"; }
wait_for registry_ready "$NODE_A_URL" "$TOKEN_A" "$NODE_B_ID" || die "Node A never saw $NODE_B_ID as Active. Registry status: $(node_status "$NODE_A_URL" "$TOKEN_A")"
wait_for registry_ready "$NODE_B_URL" "$TOKEN_B" "$NODE_A_ID" || die "Node B never saw $NODE_A_ID as Active. Registry status: $(node_status "$NODE_B_URL" "$TOKEN_B")"
ok "Each node lists the other as an Active partner, from the registry"

registry_call "$NODE_A_URL" "$TOKEN_A" registry_status
info "Node A: role $(printf '%s' "$RESP" | jq -r .node_role), snapshot #$(printf '%s' "$RESP" | jq -r .seq) ($(printf '%s' "$RESP" | jq -r .environment))"
