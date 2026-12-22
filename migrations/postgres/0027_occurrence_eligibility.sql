-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.occurrence_eligibility_v1 (
    run_id BIGINT PRIMARY KEY REFERENCES ds_private.scan_v1(run_id),
    eligibility BYTEA NOT NULL CHECK(octet_length(eligibility) <= 19999)
);
GRANT SELECT, INSERT ON ds_private.occurrence_eligibility_v1 TO ds_coverage;
