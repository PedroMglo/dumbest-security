CREATE TABLE openpgp_workload_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 125055)
) STRICT;

CREATE TRIGGER openpgp_workload_comparison_no_replace BEFORE INSERT ON openpgp_workload_comparisons
WHEN EXISTS (SELECT 1 FROM openpgp_workload_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable openpgp workload comparison'); END;

CREATE TRIGGER openpgp_workload_comparison_no_update BEFORE UPDATE ON openpgp_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable openpgp workload comparison'); END;

CREATE TRIGGER openpgp_workload_comparison_no_delete BEFORE DELETE ON openpgp_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable openpgp workload comparison'); END;
