-- Optional. Apply as owner after 0003 in a dedicated synthetic database.
CREATE TABLE ds_private.openpgp_workload_comparison_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 125055)
);
GRANT SELECT, INSERT ON ds_private.openpgp_workload_comparison_v1 TO ds_coverage;
