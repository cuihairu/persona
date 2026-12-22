-- Engine: PostgreSQL (MT-DB-002). Mirrors sqlite/0013_oidc.sql.
-- OIDC provider face (docs/src/zh/design/oidc-provider.md): authentication-only
-- third-party login. Zero-trust posture: dynamic registrations land in 'pending'
-- until an operator activates them; only the `openid` scope exists; codes and
-- secrets are stored as SHA-256 only; every step writes an oidc_audit row.

-- Third-party clients (RFC 7591). redirect_uris is a JSON array of
-- exact-match strings; status: pending -> active -> revoked.
CREATE TABLE IF NOT EXISTS oidc_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL,
    client_secret_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oidc_clients_status ON oidc_clients(status);

-- One browser authorization attempt (the /oidc/authorize hit). status:
-- pending -> approved|denied|expired -> consumed (code spent).
CREATE TABLE IF NOT EXISTS oidc_authorizations (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    state_param TEXT,
    nonce TEXT,
    code_challenge TEXT NOT NULL,
    requesting_ip TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    nm_txid TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    code_hash TEXT,
    code_expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_oidc_authz_account ON oidc_authorizations(account_id, status);
CREATE INDEX IF NOT EXISTS idx_oidc_authz_code ON oidc_authorizations(code_hash);

-- Opaque access tokens for /oidc/userinfo (hash-only storage, short TTL).
CREATE TABLE IF NOT EXISTS oidc_access_tokens (
    token_hash TEXT PRIMARY KEY,
    authorization_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_at_expiry ON oidc_access_tokens(expires_at);

-- Audit trail: one row per protocol step (the fixed vocabulary lives in
-- persona_core::auth::oidc audit constants). Also the per-client rate
-- ledger: authorize-rate checks count recent authorize_start rows.
CREATE TABLE IF NOT EXISTS oidc_audit (
    id BIGSERIAL PRIMARY KEY,
    at TEXT NOT NULL,
    event TEXT NOT NULL,
    client_id TEXT,
    account_id TEXT,
    authorization_id TEXT,
    ip TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_oidc_audit_at ON oidc_audit(at);
CREATE INDEX IF NOT EXISTS idx_oidc_audit_client ON oidc_audit(client_id, at);

-- Issuer signing keys (Ed25519). The seed stays in the database; JWKS
-- publishes only the public point. Rotating = insert a new row + retire the
-- old one (old keys stay published until retired_at is set).
CREATE TABLE IF NOT EXISTS oidc_keys (
    kid TEXT PRIMARY KEY,
    secret_seed BYTEA NOT NULL,
    created_at TEXT NOT NULL,
    retired_at TEXT
);
