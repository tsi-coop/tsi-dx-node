-- v0.4: every node has exactly one role (CM, DF or DP), chosen at initialisation and never changed.
-- Clean break from 0.3: there is no LEGACY value and no upgrade path. A 0.3 database that already has a
-- node_config row must be re-initialised; the NOT NULL step below fails on it by design.

ALTER TABLE node_config ADD COLUMN IF NOT EXISTS node_role VARCHAR(2);
ALTER TABLE node_config DROP CONSTRAINT IF EXISTS node_config_node_role_check;
ALTER TABLE node_config ADD CONSTRAINT node_config_node_role_check CHECK (node_role IN ('CM', 'DF', 'DP'));
ALTER TABLE node_config ALTER COLUMN node_role SET NOT NULL;

-- The role is immutable at the database layer: no change, and no delete-and-reinsert to get around it.
CREATE OR REPLACE FUNCTION node_config_role_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'node_config cannot be deleted: the node role is fixed at initialisation' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.node_role IS DISTINCT FROM OLD.node_role THEN
        RAISE EXCEPTION 'node_role is immutable (% -> %)', OLD.node_role, NEW.node_role USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS node_config_role_guard_update ON node_config;
CREATE TRIGGER node_config_role_guard_update BEFORE UPDATE ON node_config
    FOR EACH ROW EXECUTE FUNCTION node_config_role_guard();

DROP TRIGGER IF EXISTS node_config_role_guard_delete ON node_config;
CREATE TRIGGER node_config_role_guard_delete BEFORE DELETE ON node_config
    FOR EACH ROW EXECUTE FUNCTION node_config_role_guard();
