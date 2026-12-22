CREATE TABLE identity_format_evidence (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    identity_event_id INTEGER NOT NULL REFERENCES identity_events(event_id),
    prior_sequence INTEGER NOT NULL CHECK(prior_sequence>=0 AND prior_sequence<sequence),
    format_run_id TEXT REFERENCES format_snapshots(run_id),
    sample_position INTEGER CHECK(sample_position BETWEEN 0 AND 63),
    effective_ns INTEGER NOT NULL CHECK(effective_ns>=0),
    UNIQUE(identity_event_id,prior_sequence),
    CHECK((format_run_id IS NOT NULL AND sample_position IS NOT NULL)
       OR (format_run_id IS NULL AND sample_position IS NULL AND prior_sequence>0))
) STRICT;

CREATE INDEX identity_format_evidence_head ON identity_format_evidence(identity_event_id,sequence DESC);

CREATE TRIGGER identity_format_evidence_append BEFORE INSERT ON identity_format_evidence
WHEN NEW.prior_sequence <> coalesce((
    SELECT sequence FROM identity_format_evidence WHERE identity_event_id=NEW.identity_event_id
    ORDER BY sequence DESC LIMIT 1
),0)
BEGIN SELECT RAISE(ABORT,'format evidence conflict'); END;

CREATE TRIGGER identity_format_evidence_no_update BEFORE UPDATE ON identity_format_evidence
BEGIN SELECT RAISE(ABORT,'immutable format evidence declaration'); END;
CREATE TRIGGER identity_format_evidence_no_delete BEFORE DELETE ON identity_format_evidence
BEGIN SELECT RAISE(ABORT,'immutable format evidence declaration'); END;
