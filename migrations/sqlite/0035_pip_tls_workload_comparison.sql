CREATE TABLE pip_tls_workload_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 149887)
) STRICT;

CREATE TRIGGER pip_tls_workload_comparison_no_replace BEFORE INSERT ON pip_tls_workload_comparisons
WHEN EXISTS (SELECT 1 FROM pip_tls_workload_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable pip TLS workload comparison'); END;

CREATE TRIGGER pip_tls_workload_comparison_no_update BEFORE UPDATE ON pip_tls_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable pip TLS workload comparison'); END;

CREATE TRIGGER pip_tls_workload_comparison_no_delete BEFORE DELETE ON pip_tls_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable pip TLS workload comparison'); END;
