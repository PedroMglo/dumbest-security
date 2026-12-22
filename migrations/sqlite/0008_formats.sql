CREATE TABLE format_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 4096)
) STRICT;

CREATE TRIGGER format_snapshots_no_replace BEFORE INSERT ON format_snapshots
WHEN EXISTS (SELECT 1 FROM format_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable format snapshot'); END;

CREATE TRIGGER format_snapshots_no_update BEFORE UPDATE ON format_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable format snapshot'); END;

CREATE TRIGGER format_snapshots_no_delete BEFORE DELETE ON format_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable format snapshot'); END;
