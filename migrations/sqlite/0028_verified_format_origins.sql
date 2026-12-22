CREATE TABLE file_object_changes (
    snapshot_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    change_tag BLOB NOT NULL CHECK(length(change_tag)=32),
    PRIMARY KEY(snapshot_id,ordinal),
    FOREIGN KEY(snapshot_id,ordinal) REFERENCES file_object_modifications(snapshot_id,ordinal)
) STRICT;

CREATE TRIGGER file_object_change_no_replace BEFORE INSERT ON file_object_changes
WHEN EXISTS (SELECT 1 FROM file_object_changes WHERE snapshot_id=NEW.snapshot_id AND ordinal=NEW.ordinal)
BEGIN SELECT RAISE(ABORT, 'immutable file object change tag'); END;

CREATE TRIGGER file_object_change_no_update BEFORE UPDATE ON file_object_changes
BEGIN SELECT RAISE(ABORT, 'immutable file object change tag'); END;

CREATE TRIGGER file_object_change_no_delete BEFORE DELETE ON file_object_changes
BEGIN SELECT RAISE(ABORT, 'immutable file object change tag'); END;

CREATE TABLE verified_format_origins (
    run_id TEXT NOT NULL PRIMARY KEY REFERENCES format_snapshots(run_id),
    identity_event_id INTEGER NOT NULL REFERENCES identity_events(event_id)
) STRICT;

CREATE TRIGGER verified_format_origin_no_replace BEFORE INSERT ON verified_format_origins
WHEN EXISTS (SELECT 1 FROM verified_format_origins WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable format origin'); END;

CREATE TRIGGER verified_format_origin_no_update BEFORE UPDATE ON verified_format_origins
BEGIN SELECT RAISE(ABORT, 'immutable format origin'); END;

CREATE TRIGGER verified_format_origin_no_delete BEFORE DELETE ON verified_format_origins
BEGIN SELECT RAISE(ABORT, 'immutable format origin'); END;
