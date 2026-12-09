CREATE TABLE authentication_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    totp_issuer VARCHAR(100) NOT NULL CHECK (btrim(totp_issuer) <> ''),
    totp_skew INTEGER NOT NULL CHECK (totp_skew BETWEEN 0 AND 2),
    max_failed_attempts INTEGER NOT NULL CHECK (max_failed_attempts BETWEEN 1 AND 20),
    lockout_ns BIGINT NOT NULL CHECK (lockout_ns BETWEEN 1000000000 AND 86400000000000),
    rate_limit_per_minute INTEGER NOT NULL CHECK (rate_limit_per_minute BETWEEN 1 AND 1000)
);
