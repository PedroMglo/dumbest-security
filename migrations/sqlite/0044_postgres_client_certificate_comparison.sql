CREATE TABLE postgres_client_certificate_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 125312)
) STRICT;

CREATE TRIGGER postgres_client_certificate_comparison_no_replace
BEFORE INSERT ON postgres_client_certificate_comparisons
WHEN EXISTS (SELECT 1 FROM postgres_client_certificate_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable PostgreSQL client certificate comparison'); END;

CREATE TRIGGER postgres_client_certificate_comparison_no_update
BEFORE UPDATE ON postgres_client_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable PostgreSQL client certificate comparison'); END;

CREATE TRIGGER postgres_client_certificate_comparison_no_delete
BEFORE DELETE ON postgres_client_certificate_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable PostgreSQL client certificate comparison'); END;
