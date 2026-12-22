-- Optional. Apply as owner after 0032 and 0041 in a dedicated synthetic database.
CREATE TABLE ds_private.gnupg_keyring_comparison_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    earlier_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_source_v1(run_id),
    later_report_id BIGINT NOT NULL REFERENCES ds_private.format_lineage_source_v1(run_id),
    key_pair_id BIGINT NOT NULL REFERENCES ds_private.openpgp_pair_source_v1(run_id),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 91008),
    CHECK(earlier_report_id <> later_report_id)
);
GRANT SELECT, INSERT ON ds_private.gnupg_keyring_comparison_v1 TO ds_coverage;
