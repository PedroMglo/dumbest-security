CREATE TABLE move_reviews (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 18431)
) STRICT;

CREATE TRIGGER move_review_no_replace BEFORE INSERT ON move_reviews
WHEN EXISTS (SELECT 1 FROM move_reviews WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable move review'); END;

CREATE TRIGGER move_review_no_update BEFORE UPDATE ON move_reviews
BEGIN SELECT RAISE(ABORT, 'immutable move review'); END;

CREATE TRIGGER move_review_no_delete BEFORE DELETE ON move_reviews
BEGIN SELECT RAISE(ABORT, 'immutable move review'); END;
