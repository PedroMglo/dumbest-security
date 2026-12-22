CREATE TABLE openpgp_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 16384)
) STRICT;

CREATE TRIGGER openpgp_no_replace BEFORE INSERT ON openpgp_snapshots
WHEN EXISTS (SELECT 1 FROM openpgp_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable OpenPGP snapshot'); END;

CREATE TRIGGER openpgp_no_update BEFORE UPDATE ON openpgp_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable OpenPGP snapshot'); END;

CREATE TRIGGER openpgp_no_delete BEFORE DELETE ON openpgp_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable OpenPGP snapshot'); END;
