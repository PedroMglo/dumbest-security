CREATE TABLE format_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 1024)
) STRICT;

CREATE TRIGGER format_comparison_no_replace BEFORE INSERT ON format_comparisons
WHEN EXISTS (SELECT 1 FROM format_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable format comparison'); END;

CREATE TRIGGER format_comparison_no_update BEFORE UPDATE ON format_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable format comparison'); END;

CREATE TRIGGER format_comparison_no_delete BEFORE DELETE ON format_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable format comparison'); END;
