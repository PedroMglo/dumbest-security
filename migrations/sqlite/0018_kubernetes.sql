CREATE TABLE kubernetes_snapshots (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 65536)
) STRICT;

CREATE TRIGGER kubernetes_snapshot_no_replace BEFORE INSERT ON kubernetes_snapshots
WHEN EXISTS (SELECT 1 FROM kubernetes_snapshots WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes snapshot'); END;

CREATE TRIGGER kubernetes_snapshot_no_update BEFORE UPDATE ON kubernetes_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes snapshot'); END;

CREATE TRIGGER kubernetes_snapshot_no_delete BEFORE DELETE ON kubernetes_snapshots
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes snapshot'); END;
