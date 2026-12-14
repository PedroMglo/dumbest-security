-- Local-only, encrypted by SQLCipher. A random key is unique to this
-- catalog and copied only as part of explicit encrypted backup/restore.
CREATE TABLE local_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    key_bytes BLOB NOT NULL CHECK(length(key_bytes)=32)
) STRICT;
CREATE TABLE history (
    sequence INTEGER PRIMARY KEY,
    snapshot_id TEXT NOT NULL UNIQUE,
    domain_id TEXT NOT NULL,
    evidence_mode TEXT NOT NULL CHECK(evidence_mode='catalog'),
    scope BLOB NOT NULL CHECK(length(scope)=32),
    summary BLOB NOT NULL CHECK(length(summary) BETWEEN 1 AND 4096),
    completed_at TEXT NOT NULL CHECK(length(completed_at) BETWEEN 1 AND 64),
    FOREIGN KEY(domain_id,evidence_mode,snapshot_id)
        REFERENCES graph_snapshots(domain_id,evidence_mode,snapshot_id)
) STRICT;
CREATE TABLE locations (
    snapshot_id TEXT NOT NULL REFERENCES history(snapshot_id),
    location_tag BLOB NOT NULL CHECK(length(location_tag)=32),
    ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 19998),
    size_bytes INTEGER NOT NULL CHECK(size_bytes>=0),
    profile TEXT NOT NULL CHECK(length(profile) BETWEEN 1 AND 64),
    PRIMARY KEY(snapshot_id,location_tag),
    UNIQUE(snapshot_id,ordinal)
) STRICT;
