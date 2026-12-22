-- Optional. Apply as owner after 0005 and 0017 in a dedicated synthetic database.
CREATE TABLE ds_private.workload_receipt_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.lineage_v1(run_id),
    sequence BIGINT NOT NULL UNIQUE CHECK(sequence > 0)
);
GRANT SELECT, INSERT ON ds_private.workload_receipt_v1 TO ds_coverage;
