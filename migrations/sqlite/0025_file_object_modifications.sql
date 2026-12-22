CREATE INDEX history_by_scope_sequence ON history(domain_id,scope,sequence);

CREATE TABLE file_object_modifications (
    snapshot_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    modification_tag BLOB NOT NULL CHECK(length(modification_tag)=32),
    PRIMARY KEY(snapshot_id,ordinal),
    FOREIGN KEY(snapshot_id,ordinal) REFERENCES file_object_tags(snapshot_id,ordinal)
) STRICT;

CREATE TRIGGER file_object_modification_no_replace BEFORE INSERT ON file_object_modifications
WHEN EXISTS (SELECT 1 FROM file_object_modifications WHERE snapshot_id=NEW.snapshot_id AND ordinal=NEW.ordinal)
BEGIN SELECT RAISE(ABORT, 'immutable file object modification tag'); END;

CREATE TRIGGER file_object_modification_no_update BEFORE UPDATE ON file_object_modifications
BEGIN SELECT RAISE(ABORT, 'immutable file object modification tag'); END;

CREATE TRIGGER file_object_modification_no_delete BEFORE DELETE ON file_object_modifications
BEGIN SELECT RAISE(ABORT, 'immutable file object modification tag'); END;
