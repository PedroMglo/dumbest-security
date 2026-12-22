-- Draft schema parity only. No PostgreSQL connection/adapter is enabled yet.
CREATE TABLE scan_runs (
    run_id TEXT PRIMARY KEY,
    visited BIGINT NOT NULL CHECK (visited BETWEEN 0 AND 1000000),
    complete BOOLEAN NOT NULL,
    regular_file_visits BIGINT NOT NULL CHECK (regular_file_visits BETWEEN 0 AND visited),
    unmatched_regular_file_visits BIGINT NOT NULL CHECK (unmatched_regular_file_visits BETWEEN 0 AND regular_file_visits),
    profile_registry_version INTEGER NOT NULL CHECK (profile_registry_version IN (1, 2, 3))
);
CREATE TABLE scan_skips (
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    count BIGINT NOT NULL CHECK (count BETWEEN 1 AND 1000000),
    PRIMARY KEY (run_id, reason)
);
CREATE TABLE occurrences (
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    occurrence_index INTEGER NOT NULL CHECK (occurrence_index BETWEEN 0 AND 999999),
    kind TEXT NOT NULL,
    profile_id TEXT NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 64),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    evidence TEXT NOT NULL CHECK (evidence = 'filename_only'),
    PRIMARY KEY (run_id, occurrence_index)
);
