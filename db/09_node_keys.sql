-- v0.4 C11: the node's artefact signing keys are persisted (they were in memory only), so a restart does not lose them.
-- Retired keys stay published until the registry drops them. The private key is stored as PKCS#8 PEM, like the identity
-- key in node_certificates; encryption at rest is C13.
CREATE TABLE IF NOT EXISTS artefact_keys (
    kid             VARCHAR(128) PRIMARY KEY,
    alg             VARCHAR(16)  NOT NULL CHECK (alg IN ('EdDSA', 'ES256')),
    private_key_pem TEXT         NOT NULL,
    public_jwk      JSONB        NOT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Retired')),
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    retired_at      TIMESTAMP WITH TIME ZONE NULL
);
