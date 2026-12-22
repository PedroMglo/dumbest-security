-- Optional. Apply as owner after 0004 and 0018 in a dedicated synthetic database.
CREATE TABLE ds_private.capture_lineage_comparison_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    earlier_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    later_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 131072),
    CHECK(earlier_scan_run_id <> later_scan_run_id)
);
GRANT SELECT, INSERT ON ds_private.capture_lineage_comparison_v1 TO ds_coverage;
