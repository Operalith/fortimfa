-- FortiMFA TOTP-first MVP. Existing SMS/Telegram tables are retained for a
-- later milestone, but are not part of the authentication path.

ALTER TABLE users
    ADD COLUMN local_password_hash TEXT,
    ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN locked_until TIMESTAMPTZ;

ALTER TABLE users ALTER COLUMN preferred_channel SET DEFAULT 'totp';
ALTER TABLE users ALTER COLUMN sms_enabled SET DEFAULT FALSE;
ALTER TABLE users DROP CONSTRAINT chk_users_preferred_channel;
ALTER TABLE users ADD CONSTRAINT chk_users_preferred_channel
    CHECK (preferred_channel IN ('totp', 'sms', 'telegram', 'both'));
CREATE UNIQUE INDEX ux_users_local_username ON users (lower(username)) WHERE source_id IS NULL;

CREATE TABLE mfa_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    method VARCHAR(30) NOT NULL DEFAULT 'totp',
    status VARCHAR(30) NOT NULL DEFAULT 'pending',
    secret_ciphertext TEXT,
    pending_secret_ciphertext TEXT,
    issuer VARCHAR(100) NOT NULL,
    last_used_step BIGINT,
    activated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_mfa_credentials_user_method UNIQUE (user_id, method),
    CONSTRAINT chk_mfa_credentials_method CHECK (method = 'totp'),
    CONSTRAINT chk_mfa_credentials_status CHECK (status IN ('pending', 'active', 'disabled')),
    CONSTRAINT chk_mfa_credentials_secret CHECK (secret_ciphertext IS NOT NULL OR pending_secret_ciphertext IS NOT NULL)
);

CREATE INDEX ix_mfa_credentials_status ON mfa_credentials (status);

CREATE TABLE recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_recovery_codes_hash UNIQUE (user_id, code_hash)
);

CREATE INDEX ix_recovery_codes_active ON recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE web_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash BYTEA NOT NULL UNIQUE,
    actor_type VARCHAR(20) NOT NULL,
    actor_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_web_sessions_actor_type CHECK (actor_type IN ('admin', 'user'))
);

CREATE INDEX ix_web_sessions_expiry ON web_sessions (expires_at);
CREATE INDEX ix_web_sessions_actor ON web_sessions (actor_type, actor_id);

CREATE TABLE authentication_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    username VARCHAR(150) NOT NULL,
    source VARCHAR(30) NOT NULL,
    primary_method VARCHAR(30),
    second_factor VARCHAR(30),
    result VARCHAR(30) NOT NULL,
    reason VARCHAR(80) NOT NULL,
    source_ip INET,
    radius_client_id UUID REFERENCES radius_clients(id) ON DELETE SET NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_authentication_events_source CHECK (source IN ('radius', 'portal', 'admin', 'api')),
    CONSTRAINT chk_authentication_events_result CHECK (result IN ('success', 'failure'))
);

CREATE INDEX ix_authentication_events_created ON authentication_events (created_at DESC);
CREATE INDEX ix_authentication_events_user ON authentication_events (user_id, created_at DESC);

ALTER TABLE radius_clients
    ADD COLUMN shared_secret_ciphertext TEXT,
    ADD COLUMN description TEXT;

ALTER TABLE directory_sources
    ADD COLUMN bind_password_ciphertext TEXT,
    ADD COLUMN tls_mode VARCHAR(20) NOT NULL DEFAULT 'ldaps',
    ADD COLUMN ca_certificate_pem TEXT,
    ADD COLUMN connect_timeout_seconds INTEGER NOT NULL DEFAULT 5,
    ADD CONSTRAINT chk_directory_sources_tls_mode CHECK (tls_mode IN ('plain', 'starttls', 'ldaps'));

-- Legacy plaintext columns are retained during this non-destructive migration,
-- but the runtime never reads them. Rotate/re-enter legacy integration secrets
-- into the encrypted columns, verify them, and then blank the legacy values.

CREATE TRIGGER trg_mfa_credentials_updated_at
BEFORE UPDATE ON mfa_credentials
FOR EACH ROW EXECUTE FUNCTION set_updated_at();
