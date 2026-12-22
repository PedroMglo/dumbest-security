CREATE TABLE kubernetes_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 196608)
) STRICT;

CREATE TRIGGER kubernetes_comparison_no_replace BEFORE INSERT ON kubernetes_comparisons
WHEN EXISTS (SELECT 1 FROM kubernetes_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison'); END;

CREATE TRIGGER kubernetes_comparison_no_update BEFORE UPDATE ON kubernetes_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison'); END;

CREATE TRIGGER kubernetes_comparison_no_delete BEFORE DELETE ON kubernetes_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison'); END;
