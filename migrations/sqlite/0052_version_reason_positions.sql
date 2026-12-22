CREATE TABLE file_version_reason_positions (
    snapshot_id TEXT NOT NULL PRIMARY KEY REFERENCES file_object_captures(snapshot_id),
    reasons BLOB NOT NULL CHECK(length(reasons) <= 19999)
) STRICT;

CREATE TRIGGER file_version_reason_no_replace BEFORE INSERT ON file_version_reason_positions
WHEN EXISTS (SELECT 1 FROM file_version_reason_positions WHERE snapshot_id=NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'immutable file version reasons'); END;

CREATE TRIGGER file_version_reason_no_update BEFORE UPDATE ON file_version_reason_positions
BEGIN SELECT RAISE(ABORT, 'immutable file version reasons'); END;

CREATE TRIGGER file_version_reason_no_delete BEFORE DELETE ON file_version_reason_positions
BEGIN SELECT RAISE(ABORT, 'immutable file version reasons'); END;
