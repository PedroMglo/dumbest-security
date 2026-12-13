-- Draft immutable snapshot storage. In-memory use only at this stage.
-- Serialized content must be validated by the Rust domain boundary.
CREATE TABLE graph_snapshots (
    snapshot_id TEXT NOT NULL CHECK (length(snapshot_id) BETWEEN 1 AND 64),
    domain_id TEXT NOT NULL CHECK (length(domain_id) BETWEEN 1 AND 128),
    evidence_mode TEXT NOT NULL CHECK (evidence_mode IN ('catalog','synthetic')),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    graph_blob BLOB NOT NULL CHECK (length(graph_blob) BETWEEN 1 AND 8388608),
    PRIMARY KEY (domain_id, evidence_mode, snapshot_id)
) STRICT;
