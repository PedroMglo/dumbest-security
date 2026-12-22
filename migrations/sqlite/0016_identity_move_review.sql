-- The source declaration is immutable and precedes the reviewed move.
ALTER TABLE identity_events ADD COLUMN move_source_event INTEGER
    REFERENCES identity_events(event_id)
    CHECK(move_source_event IS NULL OR (move_source_event<>event_id AND asset>0 AND version>0));

CREATE TRIGGER identity_no_replace BEFORE INSERT ON identity_events
WHEN EXISTS (SELECT 1 FROM identity_events WHERE event_id=NEW.event_id OR sequence=NEW.sequence)
BEGIN SELECT RAISE(ABORT, 'immutable declaration'); END;
