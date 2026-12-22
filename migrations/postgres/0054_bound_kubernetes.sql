-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.bound_kubernetes_v1 (
    run_id bigint PRIMARY KEY CHECK (run_id BETWEEN 1 AND 4294967295),
    scan_run_id bigint NOT NULL REFERENCES ds_private.scan_v1(run_id),
    snapshot bytea NOT NULL CHECK (octet_length(snapshot) BETWEEN 1 AND 590848)
);

REVOKE ALL ON ds_private.bound_kubernetes_v1 FROM PUBLIC;
GRANT SELECT, INSERT ON ds_private.bound_kubernetes_v1 TO ds_coverage;
