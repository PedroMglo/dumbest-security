CREATE TABLE capture_impact_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 532608)
) STRICT;

CREATE TRIGGER capture_impact_comparison_no_replace BEFORE INSERT ON capture_impact_comparisons
WHEN EXISTS (SELECT 1 FROM capture_impact_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable capture impact comparison'); END;

CREATE TRIGGER capture_impact_comparison_no_update BEFORE UPDATE ON capture_impact_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable capture impact comparison'); END;

CREATE TRIGGER capture_impact_comparison_no_delete BEFORE DELETE ON capture_impact_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable capture impact comparison'); END;
