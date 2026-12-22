-- Optional. Apply as owner after 0004 and 0007 in a dedicated synthetic database.
CREATE TABLE ds_private.credential_reuse_source_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.credential_reuse_v1(run_id),
    earlier_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    later_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    CHECK (earlier_scan_run_id <> later_scan_run_id)
);
GRANT SELECT, INSERT ON ds_private.credential_reuse_source_v1 TO ds_coverage;
