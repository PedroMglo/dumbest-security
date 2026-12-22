-- Optional. Apply as owner after 0003 in a dedicated synthetic database.
CREATE TABLE ds_private.credential_reuse_review_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    snapshot BYTEA NOT NULL CHECK(octet_length(snapshot) BETWEEN 1 AND 115199)
);
GRANT SELECT, INSERT ON ds_private.credential_reuse_review_v1 TO ds_coverage;
