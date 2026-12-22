CREATE TABLE aws_profile_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    earlier_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    later_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 78592),
    CHECK(earlier_report_id <> later_report_id)
) STRICT;

CREATE TRIGGER aws_profile_comparison_no_replace BEFORE INSERT ON aws_profile_comparisons
WHEN EXISTS (SELECT 1 FROM aws_profile_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable AWS profile comparison'); END;

CREATE TRIGGER aws_profile_comparison_no_update BEFORE UPDATE ON aws_profile_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable AWS profile comparison'); END;

CREATE TRIGGER aws_profile_comparison_no_delete BEFORE DELETE ON aws_profile_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable AWS profile comparison'); END;
