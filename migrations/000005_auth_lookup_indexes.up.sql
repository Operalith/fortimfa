CREATE INDEX ix_users_lower_username ON users (lower(username));
CREATE INDEX ix_users_directory_source ON users (source_id) WHERE source_id IS NOT NULL;
