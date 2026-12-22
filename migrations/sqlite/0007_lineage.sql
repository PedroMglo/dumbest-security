CREATE TABLE workload_lineage (
    snapshot_id TEXT NOT NULL PRIMARY KEY REFERENCES history(snapshot_id),
    declarations BLOB NOT NULL CHECK(length(declarations) BETWEEN 1 AND 32768)
) STRICT;

CREATE TRIGGER workload_lineage_no_update BEFORE UPDATE ON workload_lineage
BEGIN SELECT RAISE(ABORT, 'immutable lineage'); END;

CREATE TRIGGER workload_lineage_no_delete BEFORE DELETE ON workload_lineage
BEGIN SELECT RAISE(ABORT, 'immutable lineage'); END;
