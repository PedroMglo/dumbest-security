CREATE TABLE systemd_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 78335)
) STRICT;

CREATE TRIGGER systemd_comparison_no_replace BEFORE INSERT ON systemd_comparisons
WHEN EXISTS (SELECT 1 FROM systemd_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable systemd comparison'); END;

CREATE TRIGGER systemd_comparison_no_update BEFORE UPDATE ON systemd_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable systemd comparison'); END;

CREATE TRIGGER systemd_comparison_no_delete BEFORE DELETE ON systemd_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable systemd comparison'); END;
