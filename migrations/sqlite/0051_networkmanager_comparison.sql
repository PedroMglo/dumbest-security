CREATE TABLE networkmanager_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 78335)
) STRICT;

CREATE TRIGGER networkmanager_comparison_no_replace BEFORE INSERT ON networkmanager_comparisons
WHEN EXISTS (SELECT 1 FROM networkmanager_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable NetworkManager comparison'); END;

CREATE TRIGGER networkmanager_comparison_no_update BEFORE UPDATE ON networkmanager_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable NetworkManager comparison'); END;

CREATE TRIGGER networkmanager_comparison_no_delete BEFORE DELETE ON networkmanager_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable NetworkManager comparison'); END;
