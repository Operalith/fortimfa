ALTER TABLE directory_sources
    ADD COLUMN secondary_host VARCHAR(255) NOT NULL DEFAULT '';
