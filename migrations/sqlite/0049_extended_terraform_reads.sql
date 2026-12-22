CREATE TABLE extended_terraform_reads (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0)
        REFERENCES verified_occurrence_formats(sequence)
) STRICT;

CREATE TRIGGER extended_terraform_read_no_replace BEFORE INSERT ON extended_terraform_reads
WHEN EXISTS (SELECT 1 FROM extended_terraform_reads WHERE sequence=NEW.sequence)
BEGIN SELECT RAISE(ABORT, 'immutable extended Terraform read'); END;

CREATE TRIGGER extended_terraform_read_no_update BEFORE UPDATE ON extended_terraform_reads
BEGIN SELECT RAISE(ABORT, 'immutable extended Terraform read'); END;

CREATE TRIGGER extended_terraform_read_no_delete BEFORE DELETE ON extended_terraform_reads
BEGIN SELECT RAISE(ABORT, 'immutable extended Terraform read'); END;
