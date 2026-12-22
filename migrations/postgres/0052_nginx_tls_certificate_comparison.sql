-- Optional. Apply as owner in a dedicated synthetic database.
CREATE TABLE ds_private.nginx_tls_certificate_comparison_v1 (
    run_id bigint PRIMARY KEY CHECK (run_id BETWEEN 1 AND 4294967295),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 197376)
);

REVOKE ALL ON ds_private.nginx_tls_certificate_comparison_v1 FROM PUBLIC;
GRANT SELECT, INSERT ON ds_private.nginx_tls_certificate_comparison_v1 TO ds_coverage;
