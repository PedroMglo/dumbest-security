CREATE TABLE kubernetes_source_bindings (
    run_id TEXT NOT NULL PRIMARY KEY REFERENCES kubernetes_snapshots(run_id),
    scan_id TEXT NOT NULL REFERENCES history(snapshot_id)
) STRICT;

CREATE TRIGGER kubernetes_source_binding_no_replace
BEFORE INSERT ON kubernetes_source_bindings
WHEN EXISTS (SELECT 1 FROM kubernetes_source_bindings WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes source binding'); END;

CREATE TRIGGER kubernetes_source_binding_no_update
BEFORE UPDATE ON kubernetes_source_bindings
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes source binding'); END;

CREATE TRIGGER kubernetes_source_binding_no_delete
BEFORE DELETE ON kubernetes_source_bindings
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes source binding'); END;

CREATE TABLE kubernetes_comparison_source_bindings (
    run_id TEXT NOT NULL PRIMARY KEY REFERENCES kubernetes_comparisons(run_id),
    earlier_scan_id TEXT NOT NULL REFERENCES history(snapshot_id),
    later_scan_id TEXT NOT NULL REFERENCES history(snapshot_id),
    CHECK (earlier_scan_id<>later_scan_id)
) STRICT;

CREATE TRIGGER kubernetes_comparison_source_binding_no_replace
BEFORE INSERT ON kubernetes_comparison_source_bindings
WHEN EXISTS (SELECT 1 FROM kubernetes_comparison_source_bindings WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison source binding'); END;

CREATE TRIGGER kubernetes_comparison_source_binding_no_update
BEFORE UPDATE ON kubernetes_comparison_source_bindings
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison source binding'); END;

CREATE TRIGGER kubernetes_comparison_source_binding_no_delete
BEFORE DELETE ON kubernetes_comparison_source_bindings
BEGIN SELECT RAISE(ABORT, 'immutable Kubernetes comparison source binding'); END;
