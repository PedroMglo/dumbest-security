CREATE TABLE partition_plan_archives (
    prefix TEXT NOT NULL PRIMARY KEY REFERENCES partition_capture_plans(prefix),
    stream INTEGER NOT NULL CHECK(stream IN (0,1)),
    registry INTEGER NOT NULL CHECK(registry > 0),
    canonical_plan BLOB NOT NULL CHECK(
        length(canonical_plan) BETWEEN 1 AND CASE stream WHEN 1 THEN 35651584 ELSE 17825792 END
    )
) STRICT;

CREATE TRIGGER partition_plan_archives_no_replace
BEFORE INSERT ON partition_plan_archives
WHEN EXISTS (SELECT 1 FROM partition_plan_archives WHERE prefix=NEW.prefix)
BEGIN SELECT RAISE(ABORT, 'immutable partition plan archive'); END;

CREATE TRIGGER partition_plan_archives_no_update
BEFORE UPDATE ON partition_plan_archives
BEGIN SELECT RAISE(ABORT, 'immutable partition plan archive'); END;

CREATE TRIGGER partition_plan_archives_no_delete
BEFORE DELETE ON partition_plan_archives
BEGIN SELECT RAISE(ABORT, 'immutable partition plan archive'); END;
