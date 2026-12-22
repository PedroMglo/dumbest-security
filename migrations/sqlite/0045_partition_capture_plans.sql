CREATE TABLE partition_capture_plans (
    prefix TEXT NOT NULL PRIMARY KEY
        CHECK(length(prefix) BETWEEN 1 AND 45 AND prefix NOT GLOB '*[^a-zA-Z0-9_-]*'),
    binding BLOB NOT NULL CHECK(length(binding)=32)
) STRICT;

CREATE TRIGGER partition_capture_plans_no_replace
BEFORE INSERT ON partition_capture_plans
WHEN EXISTS (SELECT 1 FROM partition_capture_plans WHERE prefix=NEW.prefix)
BEGIN SELECT RAISE(ABORT, 'immutable partition capture plan'); END;

CREATE TRIGGER partition_capture_plans_no_update
BEFORE UPDATE ON partition_capture_plans
BEGIN SELECT RAISE(ABORT, 'immutable partition capture plan'); END;

CREATE TRIGGER partition_capture_plans_no_delete
BEFORE DELETE ON partition_capture_plans
BEGIN SELECT RAISE(ABORT, 'immutable partition capture plan'); END;
