-- Apply as owner after the format lineage source and workload receipt migrations.
CREATE TABLE ds_private.cargo_registry_workload_comparison_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    earlier_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_source_v1(run_id),
    later_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_source_v1(run_id),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 149887),
    CHECK(earlier_report_id <> later_report_id)
);

REVOKE ALL ON ds_private.cargo_registry_workload_comparison_v1 FROM PUBLIC;
GRANT SELECT, INSERT ON ds_private.cargo_registry_workload_comparison_v1 TO ds_coverage;
