-- v0.4 C9: a trace id carried across hops, so one piece of work can be followed through every node's audit records.
ALTER TABLE sync_audit_log ADD COLUMN IF NOT EXISTS trace_id VARCHAR(64) NULL;
ALTER TABLE data_transfers ADD COLUMN IF NOT EXISTS trace_id VARCHAR(64) NULL;
ALTER TABLE app_arrivals   ADD COLUMN IF NOT EXISTS trace_id VARCHAR(64) NULL;
CREATE INDEX IF NOT EXISTS idx_sync_audit_trace ON sync_audit_log (trace_id) WHERE trace_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_transfers_trace  ON data_transfers (trace_id) WHERE trace_id IS NOT NULL;
