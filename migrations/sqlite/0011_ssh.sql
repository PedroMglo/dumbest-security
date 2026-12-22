CREATE TABLE ssh_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 8192)
) STRICT;

CREATE TRIGGER ssh_no_replace BEFORE INSERT ON ssh_snapshots
WHEN EXISTS (SELECT 1 FROM ssh_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable SSH snapshot'); END;

CREATE TRIGGER ssh_no_update BEFORE UPDATE ON ssh_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable SSH snapshot'); END;

CREATE TRIGGER ssh_no_delete BEFORE DELETE ON ssh_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable SSH snapshot'); END;
