-- Optional. Apply as owner after 0003 in a dedicated synthetic database.
CREATE TABLE ds_private.scan_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.coverage_v1(run_id),
    projection BYTEA NOT NULL CHECK(octet_length(projection) BETWEEN 1 AND 524288)
);
GRANT SELECT, INSERT ON ds_private.scan_v1 TO ds_coverage;
