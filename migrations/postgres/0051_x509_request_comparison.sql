-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.x509_request_comparison_v1 (
    run_id bigint PRIMARY KEY CHECK (run_id BETWEEN 1 AND 4294967295),
    scan_run_id bigint NOT NULL REFERENCES ds_private.scan_v1(run_id),
    request_ordinal bigint NOT NULL CHECK (request_ordinal BETWEEN 0 AND 4294967295),
    certificate_ordinal bigint NOT NULL CHECK (certificate_ordinal BETWEEN 0 AND 4294967295),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 525824),
    CHECK (request_ordinal <> certificate_ordinal)
);

REVOKE ALL ON ds_private.x509_request_comparison_v1 FROM PUBLIC;
GRANT SELECT, INSERT ON ds_private.x509_request_comparison_v1 TO ds_coverage;
