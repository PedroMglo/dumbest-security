-- Optional. Apply as owner after 0004 and 0021 in a dedicated synthetic database.
CREATE TABLE ds_private.format_lineage_source_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.format_lineage_v1(run_id),
    scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id)
);
GRANT SELECT, INSERT ON ds_private.format_lineage_source_v1 TO ds_coverage;
