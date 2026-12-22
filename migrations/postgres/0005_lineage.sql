-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.lineage_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.scan_v1(run_id),
    declarations BYTEA NOT NULL CHECK(octet_length(declarations) BETWEEN 1 AND 32768)
);
GRANT SELECT, INSERT ON ds_private.lineage_v1 TO ds_coverage;
