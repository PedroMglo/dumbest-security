-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.bound_kubernetes_comparison_v1 (
    run_id bigint PRIMARY KEY CHECK (run_id BETWEEN 1 AND 4294967295),
    earlier_scan_run_id bigint NOT NULL REFERENCES ds_private.scan_v1(run_id),
    later_scan_run_id bigint NOT NULL REFERENCES ds_private.scan_v1(run_id),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 1246208),
    CHECK (earlier_scan_run_id <> later_scan_run_id)
);

REVOKE ALL ON ds_private.bound_kubernetes_comparison_v1 FROM PUBLIC;
GRANT SELECT, INSERT ON ds_private.bound_kubernetes_comparison_v1 TO ds_coverage;
