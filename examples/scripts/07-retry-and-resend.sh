#!/usr/bin/env bash
# Step 7 - Retry, a visible final failure, and resend (C6).
#
# A contract can set how many times the sending node tries and how long it waits between tries. This script makes a
# contract with 3 tries (waits of 2 s and 3 s), stops Node B so every try fails, and shows that:
#   - the transfer ends Failed after exactly 3 attempts, with the reason on the row;
#   - the final failure is a stored audit event carrying the attempt count (never silent);
#   - once Node B is back, the Failed transfer can be resent, is delivered, and Node B holds it once.
#
# Retries are picked up by a poller that runs every 30 seconds, so a wait shorter than that is in practice rounded
# up to the next poll: this script takes about two minutes.
#
# It stops and starts Node B's container, so it needs Docker and the container name used by stack.sh
# (node-b-server-1). Without them it says so and does nothing.
#
# Requires: curl, jq, openssl, docker. Run 01 to 03 first.
#
# Usage:  ./07-retry-and-resend.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
B_CONTAINER="${NODE_B_CONTAINER:-node-b-server-1}"
if ! command -v docker >/dev/null 2>&1 || ! docker ps --format '{{.Names}}' | grep -qx "$B_CONTAINER"; then
  warn "Skipped: this step stops and starts the container '$B_CONTAINER' and cannot find it (it needs Docker and the stack from stack.sh)."
  exit 0
fi
PAYLOADS="$EXAMPLES_DIR/payloads"
RUN_ID="$(date +%s)"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1; TOKEN_B="$(login "$NODE_B_URL")" || exit 1
trap 'docker start "$B_CONTAINER" >/dev/null 2>&1 || true' EXIT   # never leave Node B stopped

step "Contract with its own retry setting (3 tries, waits of 2 s then 3 s)"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg n "Retry Demo $RUN_ID" --argjson s "$(cat "$PAYLOADS/async-contract-schema.json")" '{
  _func:"create_contract", name:$n, description:"Created by 07-retry-and-resend.sh", interaction_type:"async", schema_definition:$s,
  metadata:{format:"json", retry:{attempts:3, schedule_seconds:[2,3]}, governance_rules:{pii_anonymization:{applicant_id:"HASH",mobile:"MASK"}}},
  retention_policy_days:30, pii_fields:["applicant_id","mobile"]}')"
CID="$(printf '%s' "$RESP" | jq -r .contract_id)"
admin "$NODE_B_URL" "$TOKEN_B" contracts "$(jq -n --arg c "$CID" --arg n "$NODE_A_ID" '{_func:"invite_node",contract_id:$c,node_id:$n}')"
admin "$NODE_A_URL" "$TOKEN_A" contracts "$(jq -n --arg c "$CID" '{_func:"accept_contract",contract_id:$c}')"
ok "Contract $CID is Active on both nodes; the retry setting reached Node A in the invitation"
admin "$NODE_A_URL" "$TOKEN_A" contracts "$(jq -n --arg c "$CID" '{_func:"get_contract",contract_id:$c}')"
[ "$(printf '%s' "$RESP" | jq -r '.metadata.retry.attempts // empty')" = "3" ] || die "Node A's copy of the contract has no retry setting"

ensure_app_key retry "$CID"
KEY="$(state_get retry_api_key)"; SECRET="$(state_get retry_api_secret)"

step "Stop Node B, then send a transfer"
docker stop "$B_CONTAINER" >/dev/null || die "Could not stop $B_CONTAINER"
ok "$B_CONTAINER stopped"
client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg c "$CID" --arg d "$(b64 "$PAYLOADS/async-sample.json")" \
  '{_func:"initiate_transfer",contract_id:$c,file_name:"retry-demo.json",file_data:$d}')"
[ "$CODE" = "201" ] || [ "$CODE" = "200" ] || die "initiate_transfer failed (HTTP $CODE): $RESP"
TID="$(printf '%s' "$RESP" | jq -r .transfer_id)"
ok "Accepted: transfer_id=$TID (the call returns once the package is staged)"

step "Watch it fail after the configured number of tries"
status_of() { client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg t "$TID" '{_func:"get_transfer_status",transfer_id:$t}')"; STATUS="$(printf '%s' "$RESP" | jq -r '.status // empty')"; }
failed() { status_of; info "status: $STATUS  $(printf '%s' "$RESP" | jq -r '.error // ""' | cut -c1-110)"; [ "$STATUS" = "Failed" ]; }
WAIT_SECS=240 wait_for failed || die "The transfer never reached Failed (status $STATUS)"
printf '%s' "$RESP" | jq -r '.error' | grep -q "gave up after 3 attempts" || die "The failure reason does not say it gave up after 3 attempts: $(printf '%s' "$RESP" | jq -r .error)"
ok "Failed: $(printf '%s' "$RESP" | jq -r '.error' | cut -c1-140)"

admin "$NODE_A_URL" "$TOKEN_A" transfers '{"_func":"list_transfers"}'
ATT="$(printf '%s' "$RESP" | jq -r --arg t "$TID" '.data[]|select(.transfer_id==$t)|.attempts')"
[ "$ATT" = "3" ] || die "The transfer row shows $ATT attempts, expected 3"
ok "The row records 3 attempts"

step "The final failure is a stored event, not silence"
admin "$NODE_A_URL" "$TOKEN_A" audit "$(jq -n --arg t "$TID" '{_func:"list_audit_logs",page:1,limit:20,event_type:"TRANSFER_FAILED",search:$t}')"
EVENT="$(printf '%s' "$RESP" | jq -c --arg t "$TID" '[.data[]|select(.details.transfer_id==$t)][0] // empty')"
[ -n "$EVENT" ] || die "No TRANSFER_FAILED audit event for $TID"
[ "$(printf '%s' "$EVENT" | jq -r '.details.attempts')" = "3" ] || die "The event does not carry the attempt count: $EVENT"
ok "TRANSFER_FAILED ($(printf '%s' "$EVENT" | jq -r .severity)) with attempts=3, final=$(printf '%s' "$EVENT" | jq -r .details.final)"

step "Bring Node B back and resend"
docker start "$B_CONTAINER" >/dev/null || die "Could not start $B_CONTAINER"
up() { curl -fsS -o /dev/null "$NODE_B_URL/index.html" 2>/dev/null; }
WAIT_SECS=120 wait_for up || die "Node B did not come back"
TOKEN_B="$(login "$NODE_B_URL")" || exit 1
ok "Node B is back"
resent() { client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg t "$TID" '{_func:"resend_transfer",transfer_id:$t}')"; [ "$CODE" = "200" ]; }
WAIT_SECS=60 wait_for resent || die "resend_transfer failed (HTTP $CODE): $RESP"
ok "Resent: $(printf '%s' "$RESP" | jq -c .)"
delivered() { status_of; info "status: $STATUS"; [ "$STATUS" = "Delivered" ]; }
WAIT_SECS=120 wait_for delivered || die "The resent transfer did not reach Delivered (status $STATUS)"
ok "Delivered"

admin "$NODE_B_URL" "$TOKEN_B" transfers '{"_func":"list_transfers"}'
N="$(printf '%s' "$RESP" | jq -r --arg t "$TID" '[.data[]|select(.transfer_id==$t)]|length')"
[ "$N" = "1" ] || die "Node B holds $N rows for the transfer, expected exactly 1"
ok "Node B holds it once"

admin "$NODE_A_URL" "$TOKEN_A" audit "$(jq -n --arg t "$TID" '{_func:"list_audit_logs",page:1,limit:20,event_type:"TRANSFER_RESENT",search:$t}')"
[ "$(printf '%s' "$RESP" | jq -r --arg t "$TID" '[.data[]|select(.details.transfer_id==$t)]|length')" = "1" ] || die "No TRANSFER_RESENT audit event"
ok "The resend is in the audit trail"

step "Resend is refused for anything that is not Failed"
client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg t "$TID" '{_func:"resend_transfer",transfer_id:$t}')"
[ "$CODE" = "409" ] || die "Resending a Delivered transfer gave HTTP $CODE, expected 409"
ok "A Delivered transfer cannot be resent (409)"
client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg t "$(cat /proc/sys/kernel/random/uuid)" '{_func:"resend_transfer",transfer_id:$t}')"
[ "$CODE" = "400" ] || die "Resending an unknown transfer gave HTTP $CODE, expected 400"
ok "An unknown transfer is refused (400)"
printf '\n%s\n' "Retry, final failure and resend behaved as specified."
