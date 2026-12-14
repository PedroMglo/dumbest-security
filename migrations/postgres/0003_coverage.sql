-- Apply as the database owner after provisioning a dedicated peer-auth role.
-- The worker receives SELECT and INSERT on this table alone.
CREATE SCHEMA ds_private;
REVOKE ALL ON SCHEMA ds_private FROM PUBLIC;
CREATE TABLE ds_private.coverage_v1 (
    run_id BIGINT PRIMARY KEY CHECK(run_id BETWEEN 1 AND 4294967295),
    summary BYTEA NOT NULL CHECK(octet_length(summary) BETWEEN 1 AND 4096)
);
GRANT USAGE ON SCHEMA ds_private TO ds_coverage;
GRANT SELECT, INSERT ON ds_private.coverage_v1 TO ds_coverage;
