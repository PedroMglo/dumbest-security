CREATE TABLE scan_runs (
    run_id TEXT PRIMARY KEY NOT NULL,
    visited INTEGER NOT NULL CHECK (visited BETWEEN 0 AND 1000000),
    complete INTEGER NOT NULL CHECK (complete IN (0,1)),
    regular_file_visits INTEGER NOT NULL CHECK (regular_file_visits BETWEEN 0 AND visited),
    unmatched_regular_file_visits INTEGER NOT NULL CHECK (unmatched_regular_file_visits BETWEEN 0 AND regular_file_visits),
    profile_registry_version INTEGER NOT NULL CHECK (profile_registry_version BETWEEN 1 AND 8)
) STRICT;
CREATE TABLE scan_skips (
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count BETWEEN 1 AND 1000000),
    PRIMARY KEY (run_id, reason)
) STRICT;
CREATE TABLE occurrences (
    run_id TEXT NOT NULL REFERENCES scan_runs(run_id) ON DELETE CASCADE,
    path_hex TEXT NOT NULL,
    kind TEXT NOT NULL,
    profile_id TEXT NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 64),
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    evidence TEXT NOT NULL CHECK (evidence IN ('filename_only', 'metadata_only')),
    PRIMARY KEY (run_id, path_hex)
) STRICT;
