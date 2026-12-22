-- Optional. Apply as owner after the format lineage migration in a dedicated synthetic database.
CREATE TABLE ds_private.aws_profile_comparison_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    earlier_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_v1(run_id),
    later_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_v1(run_id),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 78592),
    CHECK(earlier_report_id <> later_report_id)
);
GRANT SELECT, INSERT ON ds_private.aws_profile_comparison_v1 TO ds_coverage;
