-- v0.5: each node runs one protocol, chosen at first setup and never changed (TSI_DX_NODE_PROTOCOL).
-- Role names belong to the protocol, so node_role is free text; DPDP's three stay enforced here for a DPDP node.

ALTER TABLE node_config ADD COLUMN IF NOT EXISTS protocol TEXT NOT NULL DEFAULT 'dpdp';
ALTER TABLE node_config ALTER COLUMN node_role TYPE TEXT;
ALTER TABLE node_config DROP CONSTRAINT IF EXISTS node_config_node_role_check;
ALTER TABLE node_config ADD CONSTRAINT node_config_node_role_check
    CHECK (protocol <> 'dpdp' OR node_role IN ('CM', 'DF', 'DP'));

CREATE OR REPLACE FUNCTION node_config_protocol_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.protocol IS DISTINCT FROM OLD.protocol THEN
        RAISE EXCEPTION 'protocol is immutable (% -> %)', OLD.protocol, NEW.protocol USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS node_config_protocol_guard_update ON node_config;
CREATE TRIGGER node_config_protocol_guard_update BEFORE UPDATE ON node_config
    FOR EACH ROW EXECUTE FUNCTION node_config_protocol_guard();
