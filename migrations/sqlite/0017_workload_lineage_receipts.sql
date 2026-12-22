CREATE TABLE workload_lineage_receipts (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    snapshot_id TEXT NOT NULL UNIQUE REFERENCES workload_lineage(snapshot_id)
) STRICT;

-- Older declarations were immutable but had no attachment sequence.
INSERT INTO workload_lineage_receipts(snapshot_id)
SELECT l.snapshot_id FROM workload_lineage l JOIN history h USING(snapshot_id)
ORDER BY h.sequence;

CREATE TRIGGER workload_lineage_receipt AFTER INSERT ON workload_lineage
BEGIN
    INSERT INTO workload_lineage_receipts(snapshot_id) VALUES(NEW.snapshot_id);
END;

CREATE TRIGGER workload_lineage_no_replace BEFORE INSERT ON workload_lineage
WHEN EXISTS (SELECT 1 FROM workload_lineage WHERE snapshot_id=NEW.snapshot_id)
BEGIN SELECT RAISE(ABORT, 'immutable lineage'); END;

CREATE TRIGGER workload_lineage_receipt_no_replace BEFORE INSERT ON workload_lineage_receipts
WHEN EXISTS (SELECT 1 FROM workload_lineage_receipts WHERE snapshot_id=NEW.snapshot_id OR sequence=NEW.sequence)
BEGIN SELECT RAISE(ABORT, 'immutable lineage receipt'); END;
CREATE TRIGGER workload_lineage_receipt_no_update BEFORE UPDATE ON workload_lineage_receipts
BEGIN SELECT RAISE(ABORT, 'immutable lineage receipt'); END;
CREATE TRIGGER workload_lineage_receipt_no_delete BEFORE DELETE ON workload_lineage_receipts
BEGIN SELECT RAISE(ABORT, 'immutable lineage receipt'); END;
