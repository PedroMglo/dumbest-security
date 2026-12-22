CREATE TABLE keepass_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 65536)
) STRICT;

CREATE TRIGGER keepass_no_replace BEFORE INSERT ON keepass_snapshots
WHEN EXISTS (SELECT 1 FROM keepass_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable KeePass snapshot'); END;

CREATE TRIGGER keepass_no_update BEFORE UPDATE ON keepass_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable KeePass snapshot'); END;

CREATE TRIGGER keepass_no_delete BEFORE DELETE ON keepass_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable KeePass snapshot'); END;
