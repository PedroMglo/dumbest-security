-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.gnupg_ownertrust_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 549888)
);
GRANT SELECT, INSERT ON ds_private.gnupg_ownertrust_v1 TO ds_coverage;
