-- Optional. Apply as owner after 0006 and 0017 in a dedicated synthetic database.
CREATE TABLE ds_private.identity_format_evidence_v1 (
    sequence BIGINT PRIMARY KEY CHECK(sequence > 0),
    event_id BIGINT NOT NULL REFERENCES ds_private.identity_event_v1(event_id),
    prior BIGINT CHECK(prior > 0 AND prior < sequence),
    effective_ns BIGINT NOT NULL CHECK(effective_ns >= 0),
    format_run_id BIGINT REFERENCES ds_private.format_v1(run_id),
    sample_position BIGINT CHECK(sample_position BETWEEN 0 AND 63),
    CHECK((format_run_id IS NULL) = (sample_position IS NULL)),
    CHECK(format_run_id IS NOT NULL OR prior IS NOT NULL),
    UNIQUE(event_id, sequence),
    UNIQUE NULLS NOT DISTINCT(event_id, prior),
    FOREIGN KEY(event_id, prior) REFERENCES ds_private.identity_format_evidence_v1(event_id, sequence)
);
GRANT SELECT, INSERT ON ds_private.identity_format_evidence_v1 TO ds_coverage;
