CREATE TABLE credential_reuse_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 8192)
) STRICT;

CREATE TRIGGER credential_reuse_no_replace BEFORE INSERT ON credential_reuse_snapshots
WHEN EXISTS (SELECT 1 FROM credential_reuse_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse snapshot'); END;

CREATE TRIGGER credential_reuse_no_update BEFORE UPDATE ON credential_reuse_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse snapshot'); END;

CREATE TRIGGER credential_reuse_no_delete BEFORE DELETE ON credential_reuse_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse snapshot'); END;
