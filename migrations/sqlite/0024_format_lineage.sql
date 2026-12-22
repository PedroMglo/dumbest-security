CREATE TABLE format_lineage (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64)
        REFERENCES format_snapshots(run_id),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 36991)
) STRICT;

CREATE TRIGGER format_lineage_no_replace BEFORE INSERT ON format_lineage
WHEN EXISTS (SELECT 1 FROM format_lineage WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable format lineage'); END;

CREATE TRIGGER format_lineage_no_update BEFORE UPDATE ON format_lineage
BEGIN SELECT RAISE(ABORT, 'immutable format lineage'); END;

CREATE TRIGGER format_lineage_no_delete BEFORE DELETE ON format_lineage
BEGIN SELECT RAISE(ABORT, 'immutable format lineage'); END;
