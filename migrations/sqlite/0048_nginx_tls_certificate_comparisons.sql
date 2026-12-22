CREATE TABLE nginx_tls_certificate_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 197376)
) STRICT;

CREATE TRIGGER nginx_tls_certificate_comparison_no_replace
BEFORE INSERT ON nginx_tls_certificate_comparisons
WHEN EXISTS (SELECT 1 FROM nginx_tls_certificate_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable NGINX TLS certificate comparison'); END;

CREATE TRIGGER nginx_tls_certificate_comparison_no_update
BEFORE UPDATE ON nginx_tls_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable NGINX TLS certificate comparison'); END;

CREATE TRIGGER nginx_tls_certificate_comparison_no_delete
BEFORE DELETE ON nginx_tls_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable NGINX TLS certificate comparison'); END;
