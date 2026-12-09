CREATE TABLE ad_radius_group_mappings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_source_id UUID NOT NULL REFERENCES directory_sources(id) ON DELETE CASCADE,
    ad_group_sid BYTEA NOT NULL CHECK (octet_length(ad_group_sid) BETWEEN 8 AND 68),
    ad_group_name TEXT NOT NULL CHECK (btrim(ad_group_name) <> ''),
    radius_group TEXT NOT NULL CHECK (octet_length(radius_group) BETWEEN 1 AND 247 AND radius_group = btrim(radius_group)),
    UNIQUE (directory_source_id, ad_group_sid)
);
