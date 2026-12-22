CREATE TABLE x509_request_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    scan_id TEXT NOT NULL CHECK(length(scan_id) BETWEEN 1 AND 64),
    request_ordinal INTEGER NOT NULL CHECK(request_ordinal >= 0),
    certificate_ordinal INTEGER NOT NULL CHECK(certificate_ordinal >= 0),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 512),
    CHECK(request_ordinal <> certificate_ordinal),
    FOREIGN KEY(scan_id,request_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal),
    FOREIGN KEY(scan_id,certificate_ordinal) REFERENCES file_object_changes(snapshot_id,ordinal)
) STRICT;

CREATE TRIGGER x509_request_comparison_no_replace
BEFORE INSERT ON x509_request_comparisons
WHEN EXISTS (SELECT 1 FROM x509_request_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable X.509 request comparison'); END;

CREATE TRIGGER x509_request_comparison_no_update
BEFORE UPDATE ON x509_request_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable X.509 request comparison'); END;

CREATE TRIGGER x509_request_comparison_no_delete
BEFORE DELETE ON x509_request_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable X.509 request comparison'); END;
