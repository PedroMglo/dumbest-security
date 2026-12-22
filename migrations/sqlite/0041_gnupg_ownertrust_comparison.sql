CREATE TABLE gnupg_ownertrust_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    earlier_snapshot_id TEXT NOT NULL,
    earlier_keyring_ordinal INTEGER NOT NULL,
    earlier_export_ordinal INTEGER NOT NULL,
    later_snapshot_id TEXT NOT NULL,
    later_keyring_ordinal INTEGER NOT NULL,
    later_export_ordinal INTEGER NOT NULL,
    comparison BLOB NOT NULL CHECK(length(comparison) BETWEEN 1 AND 50176),
    CHECK(earlier_snapshot_id <> later_snapshot_id),
    CHECK(earlier_keyring_ordinal <> earlier_export_ordinal),
    CHECK(later_keyring_ordinal <> later_export_ordinal),
    FOREIGN KEY(earlier_snapshot_id,earlier_keyring_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal),
    FOREIGN KEY(earlier_snapshot_id,earlier_export_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal),
    FOREIGN KEY(later_snapshot_id,later_keyring_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal),
    FOREIGN KEY(later_snapshot_id,later_export_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal)
) STRICT;

CREATE TRIGGER gnupg_ownertrust_comparison_no_replace BEFORE INSERT ON gnupg_ownertrust_comparisons
WHEN EXISTS (SELECT 1 FROM gnupg_ownertrust_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust comparison'); END;

CREATE TRIGGER gnupg_ownertrust_comparison_no_update BEFORE UPDATE ON gnupg_ownertrust_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust comparison'); END;

CREATE TRIGGER gnupg_ownertrust_comparison_no_delete BEFORE DELETE ON gnupg_ownertrust_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG ownertrust comparison'); END;
