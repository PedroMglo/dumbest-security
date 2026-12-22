CREATE TABLE capture_lineage_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    earlier_run_id TEXT NOT NULL REFERENCES history(snapshot_id),
    later_run_id TEXT NOT NULL REFERENCES history(snapshot_id),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 131072),
    CHECK(earlier_run_id <> later_run_id)
) STRICT;

CREATE TRIGGER capture_lineage_comparison_no_replace BEFORE INSERT ON capture_lineage_comparisons
WHEN EXISTS (SELECT 1 FROM capture_lineage_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable capture lineage comparison'); END;

CREATE TRIGGER capture_lineage_comparison_no_update BEFORE UPDATE ON capture_lineage_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable capture lineage comparison'); END;

CREATE TRIGGER capture_lineage_comparison_no_delete BEFORE DELETE ON capture_lineage_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable capture lineage comparison'); END;
