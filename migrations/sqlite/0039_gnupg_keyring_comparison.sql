CREATE TABLE gnupg_keyring_comparisons (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    earlier_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    later_report_id TEXT NOT NULL REFERENCES format_lineage(run_id),
    key_pair_id TEXT NOT NULL REFERENCES openpgp_snapshots(run_id),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 91008),
    CHECK(earlier_report_id <> later_report_id)
) STRICT;

CREATE TRIGGER gnupg_keyring_comparison_no_replace BEFORE INSERT ON gnupg_keyring_comparisons
WHEN EXISTS (SELECT 1 FROM gnupg_keyring_comparisons WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG keyring comparison'); END;

CREATE TRIGGER gnupg_keyring_comparison_no_update BEFORE UPDATE ON gnupg_keyring_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG keyring comparison'); END;

CREATE TRIGGER gnupg_keyring_comparison_no_delete BEFORE DELETE ON gnupg_keyring_comparisons
BEGIN SELECT RAISE(ABORT, 'immutable GnuPG keyring comparison'); END;
