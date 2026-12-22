CREATE TABLE identity_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 6291455)
) STRICT;

CREATE TRIGGER identity_comparison_no_replace BEFORE INSERT ON identity_comparisons
WHEN EXISTS (SELECT 1 FROM identity_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable identity comparison'); END;

CREATE TRIGGER identity_comparison_no_update BEFORE UPDATE ON identity_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable identity comparison'); END;

CREATE TRIGGER identity_comparison_no_delete BEFORE DELETE ON identity_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable identity comparison'); END;
