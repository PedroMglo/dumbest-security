CREATE TABLE compose_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 78335)
) STRICT;

CREATE TRIGGER compose_comparison_no_replace BEFORE INSERT ON compose_comparisons
WHEN EXISTS (SELECT 1 FROM compose_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Compose comparison'); END;

CREATE TRIGGER compose_comparison_no_update BEFORE UPDATE ON compose_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Compose comparison'); END;

CREATE TRIGGER compose_comparison_no_delete BEFORE DELETE ON compose_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Compose comparison'); END;
