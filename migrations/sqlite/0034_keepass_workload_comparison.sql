CREATE TABLE keepass_workload_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 338047)
) STRICT;

CREATE TRIGGER keepass_workload_comparison_no_replace BEFORE INSERT ON keepass_workload_comparisons
WHEN EXISTS (SELECT 1 FROM keepass_workload_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable KeePass workload comparison'); END;

CREATE TRIGGER keepass_workload_comparison_no_update BEFORE UPDATE ON keepass_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable KeePass workload comparison'); END;

CREATE TRIGGER keepass_workload_comparison_no_delete BEFORE DELETE ON keepass_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable KeePass workload comparison'); END;
