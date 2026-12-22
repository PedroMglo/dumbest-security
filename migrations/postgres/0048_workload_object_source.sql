-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.workload_object_source_v1 (
    earlier_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    earlier_ordinal BIGINT NOT NULL CHECK (earlier_ordinal BETWEEN 0 AND 19998),
    later_scan_run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    later_ordinal BIGINT NOT NULL CHECK (later_ordinal BETWEEN 0 AND 19998),
    earlier_source_capture BIGINT NOT NULL CHECK (earlier_source_capture > 0),
    later_source_capture BIGINT NOT NULL,
    same_location BOOLEAN NOT NULL,
    PRIMARY KEY (earlier_scan_run_id, earlier_ordinal, later_scan_run_id, later_ordinal),
    CHECK (earlier_scan_run_id <> later_scan_run_id),
    CHECK (earlier_source_capture < later_source_capture)
);
GRANT SELECT, INSERT ON ds_private.workload_object_source_v1 TO ds_coverage;
