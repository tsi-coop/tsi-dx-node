#!/usr/bin/env bash
# Step 10 - The node's keys (C11).
#
#   1. the transport key is EC P-256, and the JWK the node exports (transport_public_key, for the registry entry) is
#      the public key of the certificate the node is using;
#   2. replacing the transport key is refused unless asked for (it changes the node's identity);
#   3. artefact keys are made, listed, rotated and retired from the admin API; the published JWKS holds public keys
#      only, and a retired key stays published;
#   4. the keys are still there after the node restarts (they are stored, not in memory);
#   5. export_registry_keys gives the two values the registry operator needs.
#
# Requires: curl, jq, openssl, docker. Run 01 and 02 first (02 gives node A its EC identity).
#
# Usage:  ./10-node-keys.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
RUN_ID="$(date +%s)"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1

step "1. The exported transport key is the key of the node's certificate"
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"get_transport_public_key"}'
JWK="$(printf '%s' "$RESP" | jq -c .transport_public_key)"
[ "$(printf '%s' "$JWK" | jq -r '.kty+"/"+.crv')" = "EC/P-256" ] || die "The transport key is not EC P-256: $JWK"
printf '%s' "$JWK" | jq -e 'has("d") | not' >/dev/null || die "The exported key holds private material"
b64hex() { printf '%s' "$1" | tr '_-' '/+' | awk '{ while (length($0)%4) $0=$0"="; print }' | base64 -d | od -An -tx1 | tr -d ' \n'; }
JWK_POINT="04$(b64hex "$(printf '%s' "$JWK" | jq -r .x)")$(b64hex "$(printf '%s' "$JWK" | jq -r .y)")"
CERT_POINT="$(openssl x509 -in "$STATE_DIR/node_a.pem" -noout -pubkey | openssl ec -pubin -text -noout 2>/dev/null \
  | awk '/^pub:/{f=1;next} /^ASN1/{f=0} f' | tr -d ' :\n')"
[ "$JWK_POINT" = "$CERT_POINT" ] || die "The exported JWK is not the certificate's public key
  jwk:  $JWK_POINT
  cert: $CERT_POINT"
ok "transport_public_key is EC P-256 and equals the public key of $STATE_DIR/node_a.pem"

step "2. Replacing the transport key needs an explicit yes"
post_json "$NODE_A_URL/api/admin/node" '{"_func":"generate_transport_key"}' "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] || die "generate_transport_key without replace should be refused (HTTP $CODE): $RESP"
printf '%s' "$RESP" | grep -q "registry entry must be updated" || die "The refusal does not explain the registry impact: $RESP"
ok "Refused (400): it would change the node's identity, so the registry entry must be updated first"

step "3. Artefact keys"
K1="test-demo-ed-$RUN_ID"; K2="test-demo-es-$RUN_ID"
admin "$NODE_A_URL" "$TOKEN_A" node "$(jq -n --arg k "$K1" '{_func:"generate_artefact_key",alg:"EdDSA",kid:$k}')"
admin "$NODE_A_URL" "$TOKEN_A" node "$(jq -n --arg k "$K2" '{_func:"generate_artefact_key",alg:"ES256",kid:$k}')"
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"list_artefact_keys"}'
[ "$(printf '%s' "$RESP" | jq --arg a "$K1" --arg b "$K2" '[.keys[]|select(.kid==$a or .kid==$b)|select(.status=="Active")]|length')" = "2" ] || die "Both new keys should be Active: $RESP"
ok "EdDSA key $K1 and ES256 key $K2 are Active"
post_json "$NODE_A_URL/api/admin/node" "$(jq -n --arg k "$K1" '{_func:"generate_artefact_key",alg:"ES256",kid:$k}')" "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] || die "A duplicate key id should be refused (HTTP $CODE)"
post_json "$NODE_A_URL/api/admin/node" '{"_func":"generate_artefact_key","alg":"RS256"}' "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] || die "RS256 should be refused (HTTP $CODE)"
ok "A duplicate key id and RS256 are refused"
K3="test-demo-ed2-$RUN_ID"
admin "$NODE_A_URL" "$TOKEN_A" node "$(jq -n --arg k "$K1" --arg n "$K3" '{_func:"rotate_artefact_key",kid:$k,new_kid:$n}')"
[ "$(printf '%s' "$RESP" | jq -r --arg k "$K1" '.keys[]|select(.kid==$k)|.status')" = "Retired" ] || die "The old key should be Retired after rotation: $RESP"
[ "$(printf '%s' "$RESP" | jq -r --arg k "$K3" '.keys[]|select(.kid==$k)|.status')" = "Active" ] || die "The new key should be Active after rotation: $RESP"
ok "Rotated $K1 -> $K3: the new key is Active, the old one Retired"
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"get_artefact_jwks"}'
JWKS="$RESP"
printf '%s' "$JWKS" | jq -e '[.keys[]|has("d")]|any|not' >/dev/null || die "The published JWKS holds a private member"
[ "$(printf '%s' "$JWKS" | jq --arg k "$K1" '[.keys[]|select(.kid==$k and .retired==true)]|length')" = "1" ] || die "The retired key is not published as retired"
ok "The JWKS holds public keys only, and the retired key is still published (marked retired)"

step "4. The keys survive a restart"
SRV="$(docker ps --format '{{.Names}}' | grep '^node-a-server' | head -1)"
[ -n "$SRV" ] || die "Cannot find node A's server container"
docker restart "$SRV" >/dev/null
wait_for curl -fsS -o /dev/null "$NODE_A_URL/index.html" || die "Node A did not come back"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"get_artefact_jwks"}'
[ "$(printf '%s' "$RESP" | jq -S -c .)" = "$(printf '%s' "$JWKS" | jq -S -c .)" ] || die "The published JWKS changed across the restart"
ok "After restarting $SRV the published JWKS is identical"

step "5. What the registry operator needs"
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"export_registry_keys"}'
[ "$(printf '%s' "$RESP" | jq -c .transport_public_key)" = "$JWK" ] || die "export_registry_keys has a different transport key"
printf '%s' "$RESP" | jq -e '.artefact_jwks.keys|length>=3' >/dev/null || die "export_registry_keys has no artefact keys"
ok "export_registry_keys returns transport_public_key and artefact_jwks for the node's registry entry"
step "6. Generating a new transport key (on node B, then B's own identity is put back)"
# This changes B's identity, so for the moment B's registry entry no longer matches. The old key is restored below.
TOKEN_B="$(login "$NODE_B_URL")" || exit 1
admin "$NODE_B_URL" "$TOKEN_B" node '{"_func":"get_transport_public_key"}'; OLD_B="$(printf '%s' "$RESP" | jq -c .transport_public_key)"
admin "$NODE_B_URL" "$TOKEN_B" node '{"_func":"generate_transport_key","replace":true}'
NEW_B="$(printf '%s' "$RESP" | jq -c .transport_public_key)"
[ "$(printf '%s' "$NEW_B" | jq -r '.kty+"/"+.crv')" = "EC/P-256" ] && [ "$NEW_B" != "$OLD_B" ] || die "Node B did not get a new EC P-256 key: $RESP"
printf '%s' "$NEW_B" | jq -e 'has("d") | not' >/dev/null || die "The new key's export holds private material"
ok "A new EC P-256 transport key was generated and activated on B"
admin "$NODE_B_URL" "$TOKEN_B" node "$(jq -n --rawfile c "$STATE_DIR/node_b.pem" --rawfile k "$STATE_DIR/node_b.key" '{_func:"import_node_certificate",certificate_pem:$c,private_key_pem:$k}')"
admin "$NODE_B_URL" "$TOKEN_B" node '{"_func":"get_transport_public_key"}'
[ "$(printf '%s' "$RESP" | jq -c .transport_public_key)" = "$OLD_B" ] || die "Node B's original identity was not restored: re-run 02-identity-and-registry.sh"
ok "Node B's original identity is back, so its registry entry matches again"

printf '\n%s\n' "The node's keys are generated, exported and persisted, as specified."
