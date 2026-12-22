ALTER TABLE file_version_reason_positions ADD COLUMN hard_link_groups BLOB
    CHECK(hard_link_groups IS NULL OR length(hard_link_groups) BETWEEN 7 AND 160000);
