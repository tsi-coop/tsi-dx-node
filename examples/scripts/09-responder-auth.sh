#!/usr/bin/env bash
# Step 9 - The node authenticates itself to a contract's responder (C10).
#
# A sync contract gets its own responder secret when it is created. The node signs every call it forwards to
# sync_responder_url (X-DX-Contract-Id, X-DX-Timestamp, X-DX-Signature: HMAC-SHA256 over the contract id, the
# timestamp and the body). The script shows:
#   1. the secret is returned once, at creation, and is never shown again (not by get_contract, not to the caller's node);
#   2. a responder that checks the signature (mock /secure) accepts the node's call;
#   3. a call straight to the responder URL with no signature, a wrong signature or a stale timestamp is refused;
#   4. after rotate_responder_secret the old secret stops working until the responder is updated.
#
# Needs the updated mock responder (test/mock_responder.py: /secure); stack.sh restarts it.
# Requires: curl, jq, openssl, docker. Run 01 to 04 first.
#
# Usage:  ./09-responder-auth.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
PAYLOADS="$EXAMPLES_DIR/payloads"
RUN_ID="$(date +%s)"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1; TOKEN_B="$(login "$NODE_B_URL")" || exit 1
SAMPLE="$(jq -c . "$PAYLOADS/sync-sample.json")"
RESPONDER="http://mock-responder:8099/secure"

step "1. Create a sync contract on B: the secret is returned once"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg n "Responder Auth $RUN_ID" --arg u "$RESPONDER" --argjson s "$(cat "$PAYLOADS/sync-contract-schema.json")" '{
  _func:"create_contract", name:$n, description:"Created by 09-responder-auth.sh", interaction_type:"sync", schema_definition:$s,
  metadata:{format:"json", sync_responder_url:$u, sync_timeout_ms:10000, governance_rules:{pii_anonymization:{mobile:"MASK"}}},
  pii_fields:["mobile"]}')"
CID="$(printf '%s' "$RESP" | jq -r .contract_id)"; SECRET="$(printf '%s' "$RESP" | jq -r '.sync_responder_secret // empty')"
printf '%s' "$SECRET" | grep -Eq '^[0-9a-f]{64}$' || die "create_contract did not return a 64-hex responder secret: $RESP"
ok "Contract $CID created; the secret came back once (${SECRET:0:6}...)"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg c "$CID" '{_func:"get_contract",contract_id:$c}')"
[ "$(printf '%s' "$RESP" | jq -r '.metadata.sync_responder_secret // "none"')" = "none" ] || die "get_contract on the receiver shows the secret"
[ "$(printf '%s' "$RESP" | jq -r '.metadata.sync_responder_auth')" = "true" ] || die "get_contract does not say the contract has responder authentication"
admin "$NODE_B_URL" "$TOKEN_B" contracts '{"_func":"list_contracts"}'
printf '%s' "$RESP" | grep -q "$SECRET" && die "list_contracts shows the secret"
ok "get_contract and list_contracts do not show it again; they say responder authentication is on"

step "2. Point the contract at the checking responder and invite A"
set_responder() {  # secret the responder should check against
  admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg c "$CID" --arg u "$RESPONDER?secret=$1" '{_func:"update_contract",contract_id:$c,sync_responder_url:$u}')"
}
set_responder "$SECRET"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg c "$CID" --arg n "$NODE_A_ID" '{_func:"invite_node",contract_id:$c,node_id:$n}')"
admin "$NODE_A_URL" "$TOKEN_A" contracts "$(jq -n --arg c "$CID" '{_func:"accept_contract",contract_id:$c}')"
admin "$NODE_A_URL" "$TOKEN_A" apps "$(jq -n --arg n "auth-app-$RUN_ID" --argjson c "[\"$CID\"]" '{_func:"create_app",name:$n,description:"09",authorized_contract_ids:$c}')"
APP="$(printf '%s' "$RESP" | jq -r .id)"
admin "$NODE_A_URL" "$TOKEN_A" apps "$(jq -n --arg a "$APP" '{_func:"generate_api_key",app_id:$a}')"
AKEY="$(printf '%s' "$RESP" | jq -r .api_key)"; ASECRET="$(printf '%s' "$RESP" | jq -r .api_secret)"
admin "$NODE_A_URL" "$TOKEN_A" contracts "$(jq -n --arg c "$CID" '{_func:"get_contract",contract_id:$c}')"
printf '%s' "$RESP" | grep -q "$SECRET" && die "The sender's copy of the contract holds the responder secret"
ok "Invited and accepted; the sender's copy has no secret"

call() {
  client "$NODE_A_URL" "$AKEY" "$ASECRET" "$(jq -n --arg c "$CID" --argjson p "$SAMPLE" --arg i "a-$RUN_ID-$RANDOM" \
    '{_func:"execute_sync_request",contract_id:$c,request_payload:$p,idempotency_key:$i}')"
}

step "3. The node's signed call is accepted"
call
[ "$CODE" = "200" ] || die "The call failed (HTTP $CODE): $RESP"
[ "$(printf '%s' "$RESP" | jq -r .response_payload.authenticated)" = "true" ] || die "The responder did not authenticate the call: $RESP"
ok "The responder verified X-DX-Signature and answered"

step "4. A direct call to the responder is refused"
RC="$(docker ps --filter name=node-b --format '{{.Names}}' | grep mock-responder | head -1)"
[ -n "$RC" ] || die "Cannot find node B's mock-responder container"
direct() {  # extra python header dict -> HTTP status
  docker exec "$RC" python3 -c '
import json,sys,urllib.request,urllib.error
h=json.loads(sys.argv[2])
r=urllib.request.Request(sys.argv[1],data=b"{}",method="POST",headers=dict(h,**{"Content-Type":"application/json"}))
try: print(urllib.request.urlopen(r).status)
except urllib.error.HTTPError as e: print(e.code)' "$RESPONDER?secret=$SECRET" "$1"
}
NOW="$(date +%s%3N)"
[ "$(direct '{}')" = "401" ] || die "An unauthenticated call to the responder was not refused"
ok "No signature: 401"
[ "$(direct "{\"X-DX-Contract-Id\":\"$CID\",\"X-DX-Timestamp\":\"$NOW\",\"X-DX-Signature\":\"v1=$(printf '0%.0s' $(seq 64))\"}")" = "401" ] || die "A wrong signature was not refused"
ok "Wrong signature: 401"
STALE=$((NOW - 3600000))
SIG="v1=$(printf 'v1\n%s\n%s\n%s' "$CID" "$STALE" "$(printf '{}' | openssl dgst -sha256 -r | cut -d' ' -f1)" | openssl dgst -sha256 -hmac "$SECRET" -r | cut -d' ' -f1)"
[ "$(direct "{\"X-DX-Contract-Id\":\"$CID\",\"X-DX-Timestamp\":\"$STALE\",\"X-DX-Signature\":\"$SIG\"}")" = "401" ] || die "A correctly signed but hour-old call was not refused"
ok "Correct signature, one hour old: 401"

step "5. Rotating the secret"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg c "$CID" '{_func:"rotate_responder_secret",contract_id:$c}')"
NEW="$(printf '%s' "$RESP" | jq -r '.sync_responder_secret // empty')"
printf '%s' "$NEW" | grep -Eq '^[0-9a-f]{64}$' && [ "$NEW" != "$SECRET" ] || die "rotate_responder_secret did not return a new secret: $RESP"
call
[ "$CODE" != "200" ] && printf '%s' "$RESP" | grep -q "Responder returned HTTP 401" || die "After rotation the responder (still on the old secret) should refuse with 401: HTTP $CODE $RESP"
ok "The node now signs with the new secret; a responder still on the old one refuses it (the responder's 401 reaches the caller as an error)"
set_responder "$NEW"
call
[ "$CODE" = "200" ] && [ "$(printf '%s' "$RESP" | jq -r .response_payload.authenticated)" = "true" ] || die "After updating the responder the call failed: HTTP $CODE $RESP"
ok "With the responder on the new secret the call works again"
printf '\n%s\n' "The responder hop is authenticated, as specified."
