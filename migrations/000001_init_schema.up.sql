CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- directory_sources stores authentication backends such as LDAP/AD.
-- We keep this separate so users can be associated with a source without
-- hardcoding LDAP assumptions into the users table.
CREATE TABLE directory_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    type VARCHAR(50) NOT NULL,
    host VARCHAR(255) NOT NULL,
    port INTEGER NOT NULL,
    base_dn TEXT,
    bind_dn TEXT,
    bind_password TEXT,
    user_search_filter TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_directory_sources_type
        CHECK (type IN ('ldap', 'active_directory', 'local'))
);

CREATE UNIQUE INDEX ux_directory_sources_name
    ON directory_sources (name);

-- users stores end-user identities that can authenticate through VPN MFA.
-- The source_id can be null for local users if that is added later.
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(150) NOT NULL,
    display_name VARCHAR(150),
    source_id UUID REFERENCES directory_sources(id) ON DELETE SET NULL,
    external_id VARCHAR(255),
    status VARCHAR(30) NOT NULL DEFAULT 'active',
    preferred_channel VARCHAR(30) NOT NULL DEFAULT 'sms',
    telegram_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    sms_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_users_status
        CHECK (status IN ('active', 'disabled', 'locked')),

    CONSTRAINT chk_users_preferred_channel
        CHECK (preferred_channel IN ('sms', 'telegram', 'both'))
);

CREATE UNIQUE INDEX ux_users_username_source
    ON users (username, source_id);

CREATE INDEX ix_users_status
    ON users (status);

-- user_contacts stores user communication channels separately from identity.
CREATE TABLE user_contacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    phone_number VARCHAR(30),
    phone_verified BOOLEAN NOT NULL DEFAULT FALSE,
    email VARCHAR(255),
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_user_contacts_user_id UNIQUE (user_id)
);

CREATE INDEX ix_user_contacts_phone_number
    ON user_contacts (phone_number);

-- telegram_links stores Telegram-specific enrollment information.
-- chat_id is stored as text to avoid assumptions about numeric range and format.
CREATE TABLE telegram_links (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    bot_username VARCHAR(255),
    telegram_user_id VARCHAR(255),
    chat_id VARCHAR(255) NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_telegram_links_user_id UNIQUE (user_id),
    CONSTRAINT uq_telegram_links_chat_id UNIQUE (chat_id)
);

CREATE INDEX ix_telegram_links_is_active
    ON telegram_links (is_active);

-- radius_clients stores FortiGate or other RADIUS clients allowed to connect.
CREATE TABLE radius_clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(150) NOT NULL,
    ip_address INET NOT NULL,
    shared_secret TEXT NOT NULL,
    nas_type VARCHAR(50),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX ux_radius_clients_name
    ON radius_clients (name);

CREATE UNIQUE INDEX ux_radius_clients_ip_address
    ON radius_clients (ip_address);

-- admin_users stores web admin panel accounts.
-- Passwords must later be stored using Argon2id or bcrypt hashes, never plaintext.
CREATE TABLE admin_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(150) NOT NULL,
    password_hash TEXT NOT NULL,
    full_name VARCHAR(150),
    email VARCHAR(255),
    role VARCHAR(50) NOT NULL DEFAULT 'super_admin',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_admin_users_role
        CHECK (role IN ('super_admin', 'helpdesk', 'auditor', 'viewer'))
);

CREATE UNIQUE INDEX ux_admin_users_username
    ON admin_users (username);

CREATE UNIQUE INDEX ux_admin_users_email
    ON admin_users (email);

-- otp_transactions stores issuance and verification lifecycle metadata.
-- Do not store raw OTP values here. The actual OTP secret should live in
-- ephemeral storage such as Redis or be stored hashed if persistence is needed.
CREATE TABLE otp_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    radius_client_id UUID REFERENCES radius_clients(id) ON DELETE SET NULL,
    channel VARCHAR(30) NOT NULL,
    status VARCHAR(30) NOT NULL,
    otp_hash TEXT,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    request_ip INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_otp_transactions_channel
        CHECK (channel IN ('sms', 'telegram', 'both')),

    CONSTRAINT chk_otp_transactions_status
        CHECK (status IN ('pending', 'sent', 'verified', 'expired', 'failed', 'canceled'))
);

CREATE INDEX ix_otp_transactions_user_id
    ON otp_transactions (user_id);

CREATE INDEX ix_otp_transactions_status
    ON otp_transactions (status);

CREATE INDEX ix_otp_transactions_expires_at
    ON otp_transactions (expires_at);

CREATE INDEX ix_otp_transactions_created_at
    ON otp_transactions (created_at);

-- notification_messages stores delivery attempts to SMS and Telegram.
CREATE TABLE notification_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    otp_transaction_id UUID REFERENCES otp_transactions(id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    channel VARCHAR(30) NOT NULL,
    destination VARCHAR(255) NOT NULL,
    provider_name VARCHAR(100) NOT NULL,
    provider_message_id VARCHAR(255),
    status VARCHAR(30) NOT NULL,
    error_message TEXT,
    sent_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_notification_messages_channel
        CHECK (channel IN ('sms', 'telegram')),

    CONSTRAINT chk_notification_messages_status
        CHECK (status IN ('queued', 'sent', 'delivered', 'failed'))
);

CREATE INDEX ix_notification_messages_otp_transaction_id
    ON notification_messages (otp_transaction_id);

CREATE INDEX ix_notification_messages_user_id
    ON notification_messages (user_id);

CREATE INDEX ix_notification_messages_status
    ON notification_messages (status);

CREATE INDEX ix_notification_messages_created_at
    ON notification_messages (created_at);

-- audit_logs stores security-sensitive events and admin operations.
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_type VARCHAR(30) NOT NULL,
    actor_id UUID,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(50),
    target_id UUID,
    result VARCHAR(30) NOT NULL,
    ip_address INET,
    details JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_audit_logs_actor_type
        CHECK (actor_type IN ('admin', 'user', 'system')),

    CONSTRAINT chk_audit_logs_result
        CHECK (result IN ('success', 'failure', 'warning'))
);

CREATE INDEX ix_audit_logs_actor_type
    ON audit_logs (actor_type);

CREATE INDEX ix_audit_logs_action
    ON audit_logs (action);

CREATE INDEX ix_audit_logs_created_at
    ON audit_logs (created_at);

CREATE INDEX ix_audit_logs_target_type_target_id
    ON audit_logs (target_type, target_id);

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_directory_sources_updated_at
BEFORE UPDATE ON directory_sources
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_users_updated_at
BEFORE UPDATE ON users
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_user_contacts_updated_at
BEFORE UPDATE ON user_contacts
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_telegram_links_updated_at
BEFORE UPDATE ON telegram_links
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_radius_clients_updated_at
BEFORE UPDATE ON radius_clients
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_admin_users_updated_at
BEFORE UPDATE ON admin_users
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_otp_transactions_updated_at
BEFORE UPDATE ON otp_transactions
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();