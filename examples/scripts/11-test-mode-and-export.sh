#!/usr/bin/env bash
# Step 11 - Test mode and the audit and trace export (C12).
#
#   1. the node reports it is in test mode (what the console banner reads) and the console serves the banner script;
#   2. in test mode an artefact key id must start with "test-" (a snapshot's synthetic-key rule), and a new key gets such
#      an id by default;
#   3. one trace id gives, on BOTH nodes, an export of that piece of work: the sync call with its status and duration,
#      and nothing of the payload;
#   4. a time range exports everything in it; a request with neither is refused;
#   5. the export is itself recorded as an audit event.
#
# Requires: curl, jq, openssl. Run 01 to 04 first.
#
# Usage:  ./11-test-mode-and-export.sh
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
require_tools
RUN_ID="$(date +%s)"
TOKEN_A="$(login "$NODE_A_URL")" || exit 1; TOKEN_B="$(login "$NODE_B_URL")" || exit 1

step "1. Test mode is visible"
admin "$NODE_A_URL" "$TOKEN_A" partners '{"_func":"registry_status"}'
[ "$(printf '%s' "$RESP" | jq -r .mode)" = "test" ] || die "registry_status does not say test mode: $RESP"
[ "$(printf '%s' "$RESP" | jq -r .environment)" = "test" ] || die "The snapshot is not a test snapshot: $RESP"
ok "Node A reports mode=test on a test snapshot"
curl -fsS "$NODE_A_URL/banner.js" | grep -q "Test mode" || die "The console does not serve banner.js"   # static scripts are public; it only reads the mode with the session token
for p in dashboard audit contracts partners settings transfers apikeys users; do
  # the pages themselves sit behind the login, so check the sources this build was made from
  grep -q 'src="banner.js"' "$EXAMPLES_DIR/../../web/$p.html" || die "$p.html does not include the test-mode banner"
done
ok "banner.js is served and every console page behind the login includes it"

step "2. Key ids in test mode"
post_json "$NODE_A_URL/api/admin/node" '{"_func":"generate_artefact_key","kid":"prod-looking-key"}' "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] && printf '%s' "$RESP" | grep -q "test-" || die "A key id without test- should be refused in test mode (HTTP $CODE): $RESP"
ok "A key id that does not start with test- is refused in test mode"
admin "$NODE_A_URL" "$TOKEN_A" node '{"_func":"generate_artefact_key"}'
[ "$(printf '%s' "$RESP" | jq -r .kid)" != "${RESP:0:0}" ] && printf '%s' "$RESP" | jq -r .kid | grep -q '^test-' || die "The default key id does not start with test-: $RESP"
ok "A key made with no id gets one starting with test-: $(printf '%s' "$RESP" | jq -r .kid)"

step "3. One trace id, exported on both nodes"
CID="$(state_need sync_contract_id ./03-define-contract.sh)" || exit 1
ensure_app_key sync "$CID"; KEY="$(state_get sync_api_key)"; SECRET="$(state_get sync_api_secret)"
TRACE="export-$RUN_ID"; T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
client "$NODE_A_URL" "$KEY" "$SECRET" "$(jq -n --arg c "$CID" --arg t "$TRACE" --arg i "ex-$RUN_ID" --argjson p "$(jq -c . "$EXAMPLES_DIR/payloads/sync-sample.json")" \
  '{_func:"execute_sync_request",contract_id:$c,request_payload:$p,idempotency_key:$i,trace_id:$t}')"
[ "$CODE" = "200" ] || die "The sync call failed (HTTP $CODE): $RESP"
for side in A B; do
  url="$NODE_A_URL"; tok="$TOKEN_A"; [ $side = B ] && { url="$NODE_B_URL"; tok="$TOKEN_B"; }
  admin "$url" "$tok" audit "$(jq -n --arg t "$TRACE" '{_func:"export_audit",trace_id:$t}')"
  [ "$(printf '%s' "$RESP" | jq -r .export_version)" = "0.4-provisional" ] || die "Unexpected export: $RESP"
  [ "$(printf '%s' "$RESP" | jq -r .mode)" = "test" ] || die "The export does not carry the mode"
  [ "$(printf '%s' "$RESP" | jq '[.events[]|select(.source=="sync_call" and .status=="SUCCESS" and .trace_id==$t)]|length' --arg t "$TRACE")" = "1" ] \
    || die "Node $side's export lacks the sync call: $RESP"
  printf '%s' "$RESP" | grep -qi '"mobile"\|3210\|customer_id' && die "Node $side's export holds payload content"
  ok "Node $side: the export holds the sync call (SUCCESS, $(printf '%s' "$RESP" | jq -r '.events[]|select(.source=="sync_call")|.duration_ms') ms), trace $TRACE, no payload"
done

step "4. Time ranges, and refusals"
admin "$NODE_A_URL" "$TOKEN_A" audit "$(jq -n --arg f "$T0" '{_func:"export_audit",from:$f}')"
[ "$(printf '%s' "$RESP" | jq '[.events[]|select(.source=="sync_call")]|length')" -ge 1 ] || die "A range from $T0 should include the call: $RESP"
ok "A range starting at $T0 includes the call ($(printf '%s' "$RESP" | jq .event_count) events)"
post_json "$NODE_A_URL/api/admin/audit" '{"_func":"export_audit"}' "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] || die "An export with no trace id and no range should be refused (HTTP $CODE)"
post_json "$NODE_A_URL/api/admin/audit" '{"_func":"export_audit","trace_id":"bad id!"}' "Authorization: Bearer $TOKEN_A"
[ "$CODE" = "400" ] || die "A malformed trace id should be refused (HTTP $CODE)"
ok "No filter, and a malformed trace id, are refused (400)"

step "5. The export is itself audited"
admin "$NODE_A_URL" "$TOKEN_A" audit '{"_func":"list_audit_logs","search":"AUDIT_EXPORTED","page":1,"limit":5}'
[ "$(printf '%s' "$RESP" | jq '.data|length')" -ge 1 ] || die "No AUDIT_EXPORTED event was recorded: $RESP"
ok "AUDIT_EXPORTED events are in the audit log"
printf '\n%s\n' "Test mode is visible and enforced, and the trace export works, as specified."
