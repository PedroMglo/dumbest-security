-- Optional. Apply as owner after 0006 in a dedicated synthetic database.
CREATE TABLE ds_private.format_lineage_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.format_v1(run_id)
        CHECK(run_id BETWEEN 1 AND 4294967295),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 36991)
);
GRANT SELECT, INSERT ON ds_private.format_lineage_v1 TO ds_coverage;
