CREATE TABLE file_object_captures (
    snapshot_id TEXT NOT NULL PRIMARY KEY REFERENCES history(snapshot_id),
    epoch_tag BLOB NOT NULL CHECK(length(epoch_tag)=32)
) STRICT;

CREATE TABLE file_object_tags (
    snapshot_id TEXT NOT NULL REFERENCES file_object_captures(snapshot_id),
    ordinal INTEGER NOT NULL,
    object_tag BLOB NOT NULL CHECK(length(object_tag)=32),
    PRIMARY KEY(snapshot_id,ordinal),
    FOREIGN KEY(snapshot_id,ordinal) REFERENCES locations(snapshot_id,ordinal)
) STRICT;

CREATE INDEX file_object_matches ON file_object_tags(snapshot_id,object_tag);

CREATE TRIGGER file_object_capture_no_replace BEFORE INSERT ON file_object_captures
WHEN EXISTS (SELECT 1 FROM file_object_captures WHERE snapshot_id=NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'immutable file object capture'); END;
CREATE TRIGGER file_object_capture_no_update BEFORE UPDATE ON file_object_captures
BEGIN SELECT RAISE(ABORT, 'immutable file object capture'); END;
CREATE TRIGGER file_object_capture_no_delete BEFORE DELETE ON file_object_captures
BEGIN SELECT RAISE(ABORT, 'immutable file object capture'); END;

CREATE TRIGGER file_object_tag_no_replace BEFORE INSERT ON file_object_tags
WHEN EXISTS (SELECT 1 FROM file_object_tags WHERE snapshot_id=NEW.snapshot_id AND ordinal=NEW.ordinal)
BEGIN SELECT RAISE(ABORT, 'immutable file object tag'); END;
CREATE TRIGGER file_object_tag_no_update BEFORE UPDATE ON file_object_tags
BEGIN SELECT RAISE(ABORT, 'immutable file object tag'); END;
CREATE TRIGGER file_object_tag_no_delete BEFORE DELETE ON file_object_tags
BEGIN SELECT RAISE(ABORT, 'immutable file object tag'); END;
