CREATE TABLE radius_policy (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    version BIGINT NOT NULL DEFAULT 1,
    accept_requests BOOLEAN NOT NULL,
    challenge BOOLEAN NOT NULL,
    require_message_authenticator BOOLEAN NOT NULL,
    require_directory BOOLEAN NOT NULL,
    pilot_username VARCHAR(150) NOT NULL DEFAULT '',
    CHECK (NOT challenge OR require_message_authenticator)
);
