-- Optional. Apply as owner after 0004 in a dedicated synthetic database.
CREATE TABLE ds_private.identity_event_v1 (
    event_id BIGINT PRIMARY KEY CHECK(event_id BETWEEN 1 AND 4294967295),
    sequence BIGINT NOT NULL UNIQUE CHECK(sequence > 0),
    run_id BIGINT NOT NULL REFERENCES ds_private.scan_v1(run_id),
    ordinal BIGINT NOT NULL CHECK(ordinal BETWEEN 0 AND 19998),
    prior BIGINT CHECK(prior BETWEEN 1 AND 4294967295 AND prior <> event_id),
    asset BIGINT NOT NULL CHECK(asset BETWEEN 0 AND 4294967295),
    version BIGINT NOT NULL CHECK(version BETWEEN 0 AND 4294967295),
    effective_ns BIGINT NOT NULL CHECK(effective_ns >= 0),
    recorded_ns BIGINT NOT NULL CHECK(recorded_ns >= 0),
    CHECK((asset = 0) = (version = 0) AND (asset > 0 OR prior IS NOT NULL)),
    UNIQUE(event_id, run_id, ordinal),
    UNIQUE NULLS NOT DISTINCT(run_id, ordinal, prior),
    FOREIGN KEY (prior, run_id, ordinal) REFERENCES ds_private.identity_event_v1(event_id, run_id, ordinal)
);
CREATE INDEX identity_event_occurrence_v1 ON ds_private.identity_event_v1(run_id, ordinal, sequence DESC);
CREATE INDEX identity_event_asset_v1 ON ds_private.identity_event_v1(asset, sequence);
GRANT SELECT, INSERT ON ds_private.identity_event_v1 TO ds_coverage;
