CREATE TABLE verified_occurrence_formats (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    format_run_id TEXT NOT NULL UNIQUE REFERENCES format_snapshots(run_id),
    snapshot_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    FOREIGN KEY(snapshot_id,ordinal) REFERENCES file_object_changes(snapshot_id,ordinal)
) STRICT;

CREATE INDEX verified_occurrence_format_lookup
ON verified_occurrence_formats(snapshot_id,ordinal,sequence);

CREATE TRIGGER verified_occurrence_format_no_replace BEFORE INSERT ON verified_occurrence_formats
WHEN EXISTS (SELECT 1 FROM verified_occurrence_formats
    WHERE sequence=NEW.sequence OR format_run_id=NEW.format_run_id)
 OR EXISTS (SELECT 1 FROM verified_format_origins WHERE run_id=NEW.format_run_id)
BEGIN SELECT RAISE(ABORT, 'immutable occurrence format origin'); END;

CREATE TRIGGER verified_occurrence_format_no_update BEFORE UPDATE ON verified_occurrence_formats
BEGIN SELECT RAISE(ABORT, 'immutable occurrence format origin'); END;

CREATE TRIGGER verified_occurrence_format_no_delete BEFORE DELETE ON verified_occurrence_formats
BEGIN SELECT RAISE(ABORT, 'immutable occurrence format origin'); END;

CREATE TRIGGER verified_format_event_scope BEFORE INSERT ON verified_format_origins
WHEN EXISTS (SELECT 1 FROM verified_occurrence_formats WHERE format_run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'format already has an occurrence origin'); END;
