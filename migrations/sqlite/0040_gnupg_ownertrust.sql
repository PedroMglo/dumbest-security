CREATE TABLE gnupg_ownertrust_reviews (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot_id TEXT NOT NULL,
    keyring_ordinal INTEGER NOT NULL,
    export_ordinal INTEGER NOT NULL,
    review BLOB NOT NULL CHECK(length(review) BETWEEN 1 AND 24576),
    CHECK(keyring_ordinal <> export_ordinal),
    FOREIGN KEY(snapshot_id,keyring_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal),
    FOREIGN KEY(snapshot_id,export_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal)
) STRICT;

CREATE TRIGGER gnupg_ownertrust_no_replace BEFORE INSERT ON gnupg_ownertrust_reviews
WHEN EXISTS (SELECT 1 FROM gnupg_ownertrust_reviews WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust review'); END;

CREATE TRIGGER gnupg_ownertrust_no_update BEFORE UPDATE ON gnupg_ownertrust_reviews
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust review'); END;

CREATE TRIGGER gnupg_ownertrust_no_delete BEFORE DELETE ON gnupg_ownertrust_reviews
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust review'); END;
