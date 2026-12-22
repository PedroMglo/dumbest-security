CREATE TABLE cargo_registry_workload_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    earlier_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    later_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 149887),
    CHECK(earlier_report_id <> later_report_id)
) STRICT;

CREATE TRIGGER cargo_registry_workload_comparison_no_replace
BEFORE INSERT ON cargo_registry_workload_comparisons
WHEN EXISTS (SELECT 1 FROM cargo_registry_workload_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Cargo registry workload comparison'); END;

CREATE TRIGGER cargo_registry_workload_comparison_no_update
BEFORE UPDATE ON cargo_registry_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Cargo registry workload comparison'); END;

CREATE TRIGGER cargo_registry_workload_comparison_no_delete
BEFORE DELETE ON cargo_registry_workload_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Cargo registry workload comparison'); END;
