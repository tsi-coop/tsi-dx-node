-- v0.4 C5: inbound delivery to the application.
-- An arrival is one received async transfer, for one application authorised on the contract. The application
-- collects it through the Client API and acknowledges it by id; until then it is redelivered. A webhook is an
-- optional extra nudge (at least once); losing a webhook never loses the arrival.

ALTER TABLE apps ADD COLUMN IF NOT EXISTS webhook_url    TEXT NULL;
ALTER TABLE apps ADD COLUMN IF NOT EXISTS webhook_secret TEXT NULL;

CREATE TABLE IF NOT EXISTS app_arrivals (
    arrival_seq             BIGSERIAL PRIMARY KEY,
    app_id                  UUID         NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    transfer_id             UUID         NOT NULL,
    contract_id             UUID         NOT NULL,
    sender_node_id          VARCHAR(255) NULL,
    file_name               TEXT         NULL,
    file_size_bytes         BIGINT       NULL,
    received_at             TIMESTAMP WITH TIME ZONE NOT NULL,
    acknowledged_at         TIMESTAMP WITH TIME ZONE NULL,
    webhook_status          VARCHAR(20)  NOT NULL DEFAULT 'None'
                            CHECK (webhook_status IN ('None', 'Pending', 'Delivered', 'Failed')),
    webhook_attempts        INT          NOT NULL DEFAULT 0,
    webhook_next_attempt_at TIMESTAMP WITH TIME ZONE NULL,
    webhook_last_error      TEXT         NULL,
    -- the same transfer arriving twice (a sender retry) is one arrival
    UNIQUE (app_id, transfer_id)
);

CREATE INDEX IF NOT EXISTS idx_app_arrivals_pending ON app_arrivals (app_id, arrival_seq) WHERE acknowledged_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_app_arrivals_webhook ON app_arrivals (webhook_next_attempt_at) WHERE webhook_status = 'Pending';
