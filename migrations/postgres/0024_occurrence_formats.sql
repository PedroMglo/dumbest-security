-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.occurrence_format_v1 (
    sequence BIGINT PRIMARY KEY CHECK(sequence > 0),
    run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    ordinal BIGINT NOT NULL CHECK(ordinal BETWEEN 0 AND 19998),
    source_sequence BIGINT NOT NULL CHECK(source_sequence > 0),
    sample BYTEA NOT NULL CHECK(octet_length(sample) BETWEEN 1 AND 2048),
    UNIQUE(run_id, source_sequence)
);
CREATE INDEX ON ds_private.occurrence_format_v1(run_id, ordinal, source_sequence DESC);
GRANT SELECT, INSERT ON ds_private.occurrence_format_v1 TO ds_coverage;
