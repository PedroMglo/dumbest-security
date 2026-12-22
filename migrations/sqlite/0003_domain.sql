-- Bind the on-disk catalog to its first explicitly selected security domain.
CREATE TABLE catalog_domain (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    domain_id TEXT NOT NULL CHECK (length(domain_id) BETWEEN 1 AND 128)
) STRICT;
