-- Local only. An annotation concerns one scoped location, never a secret.
CREATE UNIQUE INDEX history_scope_key ON history(snapshot_id,scope);
CREATE TABLE review_events (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    event_id INTEGER NOT NULL UNIQUE CHECK(event_id BETWEEN 1 AND 4294967295),
    prior INTEGER REFERENCES review_events(event_id) CHECK(prior<>event_id),
    snapshot_id TEXT NOT NULL,
    scope BLOB NOT NULL CHECK(length(scope)=32),
    location_tag BLOB NOT NULL CHECK(length(location_tag)=32),
    owner INTEGER NOT NULL CHECK(owner BETWEEN 0 AND 4294967295),
    purpose TEXT NOT NULL CHECK(purpose IN ('unknown','service','personal','test','backup')),
    state TEXT NOT NULL CHECK(state IN ('pending','investigate','reviewed')),
    effective_ns INTEGER NOT NULL CHECK(effective_ns>=0),
    recorded_ns INTEGER NOT NULL CHECK(recorded_ns>=0),
    FOREIGN KEY(snapshot_id,scope) REFERENCES history(snapshot_id,scope),
    FOREIGN KEY(snapshot_id,location_tag) REFERENCES locations(snapshot_id,location_tag)
) STRICT;
CREATE INDEX review_by_location ON review_events(scope,location_tag,sequence DESC);
CREATE TRIGGER review_append BEFORE INSERT ON review_events
WHEN NEW.prior IS NOT (
    SELECT event_id FROM review_events
    WHERE scope=NEW.scope AND location_tag=NEW.location_tag
    ORDER BY sequence DESC LIMIT 1
)
BEGIN SELECT RAISE(ABORT,'review conflict'); END;
CREATE TRIGGER review_no_update BEFORE UPDATE ON review_events
BEGIN SELECT RAISE(ABORT,'immutable review'); END;
CREATE TRIGGER review_no_delete BEFORE DELETE ON review_events
BEGIN SELECT RAISE(ABORT,'immutable review'); END;
