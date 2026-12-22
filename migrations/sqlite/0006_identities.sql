-- A declaration applies to one run and occurrence. Path reuse never transfers it.
CREATE TABLE identity_events (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    event_id INTEGER NOT NULL UNIQUE CHECK(event_id BETWEEN 1 AND 4294967295),
    prior INTEGER REFERENCES identity_events(event_id) CHECK(prior<>event_id),
    snapshot_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    asset INTEGER NOT NULL CHECK(asset BETWEEN 0 AND 4294967295),
    version INTEGER NOT NULL CHECK(version BETWEEN 0 AND 4294967295),
    effective_ns INTEGER NOT NULL CHECK(effective_ns>=0),
    recorded_ns INTEGER NOT NULL CHECK(recorded_ns>=0),
    CHECK((asset=0 AND version=0 AND prior IS NOT NULL) OR (asset>0 AND version>0)),
    FOREIGN KEY(snapshot_id,ordinal) REFERENCES locations(snapshot_id,ordinal)
) STRICT;
CREATE INDEX identity_head ON identity_events(snapshot_id,ordinal,sequence DESC);
CREATE INDEX identity_members ON identity_events(asset,sequence);
CREATE TRIGGER identity_append BEFORE INSERT ON identity_events
WHEN NEW.prior IS NOT (
    SELECT event_id FROM identity_events WHERE snapshot_id=NEW.snapshot_id AND ordinal=NEW.ordinal
    ORDER BY sequence DESC LIMIT 1
)
BEGIN SELECT RAISE(ABORT,'identity conflict'); END;
CREATE TRIGGER identity_no_update BEFORE UPDATE ON identity_events
BEGIN SELECT RAISE(ABORT,'immutable declaration'); END;
CREATE TRIGGER identity_no_delete BEFORE DELETE ON identity_events
BEGIN SELECT RAISE(ABORT,'immutable declaration'); END;
