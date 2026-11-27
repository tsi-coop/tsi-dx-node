#!/usr/bin/env bash
# Step 8 - One trace id and one time budget across nested calls (C9).
#
# The chain, three hops through two nodes:
#
#   application on A --> node A --> node B --> relay (an application behind B's responder URL)
#        --> node B's Client API --> node A --> echo responder at A
#
# The relay waits on its own clock, then calls back through its own node, passing on the trace id and what is left of
# the budget it was told (the X-DX-Trace-Id and X-DX-Deadline-Ms headers). The script shows:
#   1. the same trace id on every hop, in the audit records of BOTH nodes, and on the async lane too;
#   2. the budget shrinks hop by hop, and the last responder is told what is really left;
#   3. a slow service at the end of the chain cannot make the whole piece of work run past the first caller's deadline
#      (it fails with ERR_DEADLINE_EXCEEDED at the budget, not at the contract's 10 s timeout), and that does not
#      count against the service's circuit breaker;
#   4. with no budget left, the call is refused at once; malformed trace ids and budgets are refused.
#
# The trace id and budget travel in the nodes' own request body, never in the DPDP envelope or a DPDP-* header.
#
# Needs the updated mock responder (test/mock_responder.py: /echo, /slow, /relay); stack.sh restarts it.
# Requires: curl, jq, openssl. Run 01 to 04 first.
#
# Usage:  ./08-trace-and-deadline.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
PAYLOADS="$EXAMPLES_DIR/payloads"
RUN_ID="$(date +%s)"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1; TOKEN_B="$(login "$NODE_B_URL")" || exit 1
now_ms() { date +%s%3N; }
SAMPLE="$(jq -c . "$PAYLOADS/sync-sample.json")"

# make_sync_contract RECEIVER_URL RECEIVER_TOKEN NAME RESPONDER_URL INVITEE_ID INVITEE_URL INVITEE_TOKEN -> contract id
make_sync_contract() {
  local rurl="$1" rtok="$2" name="$3" responder="$4" invitee="$5" iurl="$6" itok="$7" cid
  admin "$rurl" "$rtok" contracts "$(jq -n --arg n "$name" --arg u "$responder" --argjson s "$(cat "$PAYLOADS/sync-contract-schema.json")" '{
    _func:"create_contract", name:$n, description:"Created by 08-trace-and-deadline.sh", interaction_type:"sync", schema_definition:$s,
    metadata:{format:"json", sync_responder_url:$u, sync_timeout_ms:10000, governance_rules:{pii_anonymization:{mobile:"MASK"}}},
    pii_fields:["mobile"]}')"
  cid="$(printf '%s' "$RESP" | jq -r .contract_id)"
  admin "$rurl" "$rtok" contracts "$(jq -n --arg c "$cid" --arg n "$invitee" '{_func:"invite_node",contract_id:$c,node_id:$n}')"
  admin "$iurl" "$itok" contracts "$(jq -n --arg c "$cid" '{_func:"accept_contract",contract_id:$c}')"
  printf '%s' "$cid"
}
# make_app URL TOKEN NAME CONTRACT_ID... -> sets APP_KEY, APP_SECRET
make_app() {
  local url="$1" tok="$2" name="$3"; shift 3
  admin "$url" "$tok" apps "$(jq -n --arg n "$name" --argjson c "$(printf '%s\n' "$@" | jq -R . | jq -sc .)" \
    '{_func:"create_app",name:$n,description:"Created by 08-trace-and-deadline.sh",authorized_contract_ids:$c}')"
  local app; app="$(printf '%s' "$RESP" | jq -r .id)"
  admin "$url" "$tok" apps "$(jq -n --arg a "$app" '{_func:"generate_api_key",app_id:$a}')"
  APP_KEY="$(printf '%s' "$RESP" | jq -r .api_key)"; APP_SECRET="$(printf '%s' "$RESP" | jq -r .api_secret)"
}
audit_rows() {   # url token trace -> JSON array of the sync audit rows with that trace id
  admin "$1" "$2" transfers "$(jq -n --arg t "$3" '{_func:"list_sync_audit_logs",trace_id:$t,limit:50}')"
  printf '%s' "$RESP" | jq -c '.data'
}

step "Contracts: two services on A (echo, slow echo) and two relay services on B that call them"
ECHO_A="http://mock-responder:8099"
X1="$(make_sync_contract "$NODE_A_URL" "$TOKEN_A" "Trace Echo $RUN_ID" "$ECHO_A/echo" "$NODE_B_ID" "$NODE_B_URL" "$TOKEN_B")"
X2="$(make_sync_contract "$NODE_A_URL" "$TOKEN_A" "Trace Slow Echo $RUN_ID" "$ECHO_A/echo?sleep_ms=8000" "$NODE_B_ID" "$NODE_B_URL" "$TOKEN_B")"
make_app "$NODE_B_URL" "$TOKEN_B" "relay-app-$RUN_ID" "$X1" "$X2"; RKEY="$APP_KEY"; RSECRET="$APP_SECRET"
relay_url() { echo "http://mock-responder:8099/relay?node=http://server:8080&key=$RKEY&secret=$RSECRET&contract=$1&delay_ms=1500"; }
Y1="$(make_sync_contract "$NODE_B_URL" "$TOKEN_B" "Trace Relay $RUN_ID" "$(relay_url "$X1")" "$NODE_A_ID" "$NODE_A_URL" "$TOKEN_A")"
Y2="$(make_sync_contract "$NODE_B_URL" "$TOKEN_B" "Trace Relay To Slow $RUN_ID" "$(relay_url "$X2")" "$NODE_A_ID" "$NODE_A_URL" "$TOKEN_A")"
make_app "$NODE_A_URL" "$TOKEN_A" "caller-app-$RUN_ID" "$Y1" "$Y2"; AKEY="$APP_KEY"; ASECRET="$APP_SECRET"
ok "Echo $X1, slow echo $X2 on A; relays $Y1 and $Y2 on B; an application on each side"

call() {   # contract [extra_json]  -> RESP/CODE of execute_sync_request from the application on A
  local extra="${2:-}"; [ -n "$extra" ] || extra='{}'
  client "$NODE_A_URL" "$AKEY" "$ASECRET" "$(jq -n --arg c "$1" --argjson p "$SAMPLE" --argjson x "$extra" --arg i "t-$RUN_ID-$RANDOM" \
    '{_func:"execute_sync_request",contract_id:$c,request_payload:$p,idempotency_key:$i} + $x')"
}

step "1. One trace id on every hop, and a budget that shrinks"
TRACE="demo-$RUN_ID"
T0="$(now_ms)"; call "$Y1" "{\"trace_id\":\"$TRACE\",\"deadline_ms\":8000}"; T1="$(now_ms)"
[ "$CODE" = "200" ] || die "The chain call failed (HTTP $CODE): $RESP"
[ "$(printf '%s' "$RESP" | jq -r .trace_id)" = "$TRACE" ] || die "The reply does not carry the trace id: $RESP"
R="$(printf '%s' "$RESP" | jq -c .response_payload.relay)"
[ "$(printf '%s' "$R" | jq -r .nested_status)" = "200" ] || die "The nested call failed: $R"
[ "$(printf '%s' "$R" | jq -r .trace_id)" = "$TRACE" ] || die "The relay (hop 2) was not given the trace id: $R"
[ "$(printf '%s' "$R" | jq -r .nested.response_payload.trace_id)" = "$TRACE" ] || die "The last responder (hop 3) was not given the trace id: $R"
ok "The same trace id '$TRACE' reached the relay and the last responder, and came back in the reply ($((T1-T0)) ms in all)"
IN="$(printf '%s' "$R" | jq -r .budget_in_ms)"; PASSED="$(printf '%s' "$R" | jq -r .budget_passed_on_ms)"; LAST="$(printf '%s' "$R" | jq -r .nested.response_payload.deadline_ms)"
info "budget: caller gave 8000 ms; the relay was told $IN ms; it waited 1500 ms and passed on $PASSED ms; the last responder was told $LAST ms"
[ "$IN" -le 8000 ] && [ "$IN" -gt 5000 ] || die "The relay's budget ($IN ms) is not what is left of 8000 ms"
[ "$PASSED" -le $((IN - 1400)) ] || die "The relay passed on $PASSED ms, not what is left after its 1500 ms wait"
[ "$LAST" -gt 0 ] && [ "$LAST" -lt "$PASSED" ] || die "The last responder's budget ($LAST ms) did not shrink below $PASSED ms"
ok "The budget shrank at every hop: 8000 > $IN > $PASSED > $LAST ms"

RA="$(audit_rows "$NODE_A_URL" "$TOKEN_A" "$TRACE")"; RB="$(audit_rows "$NODE_B_URL" "$TOKEN_B" "$TRACE")"
[ "$(printf '%s' "$RA" | jq 'length')" = "2" ] && [ "$(printf '%s' "$RB" | jq 'length')" = "2" ] || die "Expected 2 audit rows on each node for the trace; A has $(printf '%s' "$RA" | jq 'length'), B has $(printf '%s' "$RB" | jq 'length')"
[ "$(printf '%s' "$RA$RB" | jq -s '[.[][]|.trace_id]|unique|length')" = "1" ] || die "The audit rows do not all carry one trace id"
ok "Both nodes' audit records carry the trace id: 2 rows on A (the call out, the nested call in) and 2 on B"

step "2. A slow service at the end cannot run past the first caller's deadline"
TRACE2="late-$RUN_ID"
T0="$(now_ms)"; call "$Y2" "{\"trace_id\":\"$TRACE2\",\"deadline_ms\":4000}"; T1="$(now_ms)"
[ "$CODE" = "200" ] || die "The outer call should still answer (the relay reports the nested failure): HTTP $CODE $RESP"
R="$(printf '%s' "$RESP" | jq -c .response_payload.relay)"
[ "$(printf '%s' "$R" | jq -r .nested_status)" = "504" ] || die "The nested call to the 8 s service should end in 504 at the budget: $R"
printf '%s' "$R" | jq -r '.nested.message // ""' | grep -q "ERR_DEADLINE_EXCEEDED" || die "The nested failure is not ERR_DEADLINE_EXCEEDED: $R"
EL=$((T1-T0))
[ "$EL" -lt 6500 ] || die "The whole chain took $EL ms: it ran past the 4000 ms budget (the service takes 8000 ms)"
ok "The 8 s service was cut off at the budget: ERR_DEADLINE_EXCEEDED after $EL ms in all, not 8000 + 1500 ms"
[ "$(printf '%s' "$R" | jq -r .budget_passed_on_ms)" -le 2600 ] || die "The relay passed on more than what was left: $R"
admin "$NODE_B_URL" "$TOKEN_B" transfers '{"_func":"list_breakers"}'
[ "$(printf '%s' "$RESP" | jq --arg c "$X2" '[.[]|select(.contract_id==$c)]|length')" = "0" ] || die "A deadline-limited timeout was counted against the service's circuit breaker"
ok "A call ended by the caller's deadline is not held against the service: no circuit breaker entry"

step "3. No budget left: refused at once"
T0="$(now_ms)"; call "$Y1" "{\"trace_id\":\"none-$RUN_ID\",\"deadline_ms\":50}"; T1="$(now_ms)"
[ "$CODE" = "504" ] || die "A 50 ms budget gave HTTP $CODE, expected 504: $RESP"
printf '%s' "$RESP" | grep -q "ERR_DEADLINE_EXCEEDED" || die "The refusal is not ERR_DEADLINE_EXCEEDED: $RESP"
[ $((T1-T0)) -lt 1500 ] || die "The refusal took $((T1-T0)) ms: it should not wait"
ok "504 ERR_DEADLINE_EXCEEDED in $((T1-T0)) ms, with nothing sent to node B"
[ "$(audit_rows "$NODE_A_URL" "$TOKEN_A" "none-$RUN_ID" | jq -r '.[0].status')" = "TIMEOUT" ] || die "The refusal is not in node A's audit trail"
[ "$(audit_rows "$NODE_B_URL" "$TOKEN_B" "none-$RUN_ID" | jq 'length')" = "0" ] || die "Node B saw a call that should never have been sent"
ok "It is in node A's audit trail (TIMEOUT) and node B saw nothing"

step "4. Malformed values are refused"
call "$Y1" '{"trace_id":"has space"}';   [ "$CODE" = "400" ] || die "A trace id with a space gave HTTP $CODE, expected 400"
call "$Y1" '{"trace_id":"ravi@bank.example"}'; [ "$CODE" = "400" ] || die "A trace id that looks like a handle gave HTTP $CODE, expected 400"
call "$Y1" '{"deadline_ms":0}';            [ "$CODE" = "400" ] || die "deadline_ms 0 gave HTTP $CODE, expected 400"
call "$Y1" '{"deadline_ms":-5}';           [ "$CODE" = "400" ] || die "deadline_ms -5 gave HTTP $CODE, expected 400"
call "$Y1" '{"deadline_ms":999999999}';    [ "$CODE" = "400" ] || die "deadline_ms 999999999 gave HTTP $CODE, expected 400"
ok "A bad trace id or budget is a 400"
call "$Y1" ""; [ "$CODE" = "200" ] || die "Without a trace id or budget the call should work as before (HTTP $CODE)"
[ "$(printf '%s' "$RESP" | jq -r .trace_id | wc -c)" -gt 30 ] || die "The node did not make a trace id when none was given"
ok "With none given the node makes a trace id (the reply carries it) and the contract's own timeout applies"

step "5. The async lane carries the trace id too"
ASYNC_CID="$(state_need async_contract_id ./03-define-contract.sh)" || exit 1
ensure_app_key async "$ASYNC_CID"; KEY="$(state_get async_api_key)"; SECRET="$(state_get async_api_secret)"
RKEY2="$(state_get recv_api_key)"; RSECRET2="$(state_get recv_api_secret)"
[ -n "$RKEY2" ] || die "Run 04-async-transfer.sh first (it creates the receiving application)"
ATRACE="async-$RUN_ID"
client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg c "$ASYNC_CID" --arg t "$ATRACE" --arg d "$(b64 "$PAYLOADS/async-sample.json")" \
  '{_func:"initiate_transfer",contract_id:$c,file_name:"trace-demo.json",file_data:$d,trace_id:$t}')"
[ "$CODE" = "201" ] || [ "$CODE" = "200" ] || die "initiate_transfer failed (HTTP $CODE): $RESP"
[ "$(printf '%s' "$RESP" | jq -r .trace_id)" = "$ATRACE" ] || die "The transfer did not keep the trace id: $RESP"
ATID="$(printf '%s' "$RESP" | jq -r .transfer_id)"
arrived() { client "$NODE_B_URL" "$RKEY2" "$RSECRET2" '{"_func":"collect","limit":200}'; printf '%s' "$RESP" | jq -e --arg t "$ATID" 'any(.arrivals[]?; .transfer_id==$t)' >/dev/null 2>&1; }
wait_for arrived || die "The transfer never arrived on node B"
[ "$(printf '%s' "$RESP" | jq -r --arg t "$ATID" '.arrivals[]|select(.transfer_id==$t)|.trace_id')" = "$ATRACE" ] || die "The arrival on node B does not carry the trace id"
ok "Node B's application collects the arrival with trace_id=$ATRACE, the one the sender gave"
admin "$NODE_B_URL" "$TOKEN_B" transfers '{"_func":"list_transfers"}'
[ "$(printf '%s' "$RESP" | jq -r --arg t "$ATID" '.data[]|select(.transfer_id==$t)|.trace_id')" = "$ATRACE" ] || die "Node B's transfer row does not carry the trace id"
ok "Node B's transfer record carries it as well"
printf '\n%s\n' "The trace id and the time budget followed the work across hops, as specified."
