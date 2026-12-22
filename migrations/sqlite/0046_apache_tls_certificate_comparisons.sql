CREATE TABLE apache_tls_certificate_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 108928)
) STRICT;

CREATE TRIGGER apache_tls_certificate_comparison_no_replace
BEFORE INSERT ON apache_tls_certificate_comparisons
WHEN EXISTS (SELECT 1 FROM apache_tls_certificate_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Apache TLS certificate comparison'); END;

CREATE TRIGGER apache_tls_certificate_comparison_no_update
BEFORE UPDATE ON apache_tls_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Apache TLS certificate comparison'); END;

CREATE TRIGGER apache_tls_certificate_comparison_no_delete
BEFORE DELETE ON apache_tls_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Apache TLS certificate comparison'); END;
