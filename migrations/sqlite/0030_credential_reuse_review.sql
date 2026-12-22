CREATE TABLE credential_reuse_reviews (
    run_id TEXT NOT NULL PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 64),
    snapshot BLOB NOT NULL CHECK(length(snapshot) BETWEEN 1 AND 115199)
) STRICT;

CREATE TRIGGER reuse_review_no_replace BEFORE INSERT ON credential_reuse_reviews
WHEN EXISTS (SELECT 1 FROM credential_reuse_reviews WHERE run_id=NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse review'); END;

CREATE TRIGGER reuse_review_no_update BEFORE UPDATE ON credential_reuse_reviews
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse review'); END;

CREATE TRIGGER reuse_review_no_delete BEFORE DELETE ON credential_reuse_reviews
BEGIN SELECT RAISE(ABORT, 'immutable credential reuse review'); END;
