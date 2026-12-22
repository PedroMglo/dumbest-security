use super::{
    local::{version, AWS_PROFILE_COMPARISON_VERSION},
    SqliteGraphCatalog,
};
use crate::StorageError::{self, Conflict, Corrupt, InvalidRecord, Unavailable};
use ds_domain::{
    formats::lineage::{
        aws_profiles::comparison::{
            storage::{Page, Request, Store, Stored, MAX_BYTES, PAGE_SIZE},
            Comparison,
        },
        FormatLineage,
    },
    RunId,
};
use rusqlite::{params, Connection, Row, TransactionBehavior};

const COLUMNS: &str = "CASE WHEN length(run_id) BETWEEN 1 AND 64 THEN run_id END,
    CASE WHEN length(earlier_report_id) BETWEEN 1 AND 64 THEN earlier_report_id END,
    CASE WHEN length(later_report_id) BETWEEN 1 AND 64 THEN later_report_id END,
    CASE WHEN length(snapshot) BETWEEN 1 AND ?1 THEN snapshot END";

fn run_id(row: &Row<'_>, column: usize) -> Result<RunId, StorageError> {
    let value = row.get_ref(column).map_err(|_| Corrupt)?;
    RunId::parse(value.as_str().map_err(|_| Corrupt)?).ok_or(Corrupt)
}

impl SqliteGraphCatalog {
    fn supports_aws_profile_comparisons(&self) -> Result<bool, StorageError> {
        Ok(version(&self.connection)? >= AWS_PROFILE_COMPARISON_VERSION)
    }

    fn aws_profile_sources(
        &self,
        [earlier, later]: &[RunId; 2],
    ) -> Result<[FormatLineage; 2], StorageError> {
        Ok([
            self.format_lineage_record(earlier)?.ok_or(InvalidRecord)?,
            self.format_lineage_record(later)?.ok_or(InvalidRecord)?,
        ])
    }

    fn decode_aws_profile_comparison(&self, row: &Row<'_>) -> Result<Stored, StorageError> {
        let runs = [run_id(row, 1)?, run_id(row, 2)?];
        let [earlier, later] = self.aws_profile_sources(&runs).map_err(|_| Corrupt)?;
        let bytes = row
            .get_ref(3)
            .map_err(|_| Corrupt)?
            .as_blob()
            .map_err(|_| Corrupt)?;
        Stored::decode(runs, bytes, [&earlier, &later]).ok_or(Corrupt)
    }

    fn aws_profile_comparison(
        &self,
        tx: &Connection,
        run: &RunId,
    ) -> Result<Option<Stored>, StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM aws_profile_comparisons WHERE run_id=?2");
        let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![MAX_BYTES, run.as_str()])
            .map_err(|_| Corrupt)?;
        rows.next()
            .map_err(|_| Corrupt)?
            .map(|row| self.decode_aws_profile_comparison(row))
            .transpose()
    }

    pub(super) fn verify_aws_profile_comparisons(
        &self,
        tx: &Connection,
    ) -> Result<(), StorageError> {
        let sql = format!("SELECT {COLUMNS} FROM aws_profile_comparisons ORDER BY run_id");
        let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
        let mut rows = stmt.query([MAX_BYTES]).map_err(|_| Corrupt)?;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            run_id(row, 0)?;
            self.decode_aws_profile_comparison(row)?;
        }
        Ok(())
    }
}

impl Store for SqliteGraphCatalog {
    type Error = StorageError;

    fn save_aws_profile_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<(), StorageError> {
        if !self.supports_aws_profile_comparisons()? {
            return Err(InvalidRecord);
        }
        // Source reads use the same connection and share the archive transaction.
        let tx =
            rusqlite::Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
                .map_err(|_| Unavailable)?;
        if let Some(saved) = self.aws_profile_comparison(&tx, run)? {
            return saved
                .matches_request(&request)
                .then_some(())
                .ok_or(Conflict);
        }
        let [earlier, later] = request.runs();
        let comparison = Stored::new(&request, self.aws_profile_sources(request.runs())?)
            .ok_or(InvalidRecord)?;
        tx.execute(
            "INSERT INTO aws_profile_comparisons(run_id,earlier_report_id,later_report_id,snapshot)
             VALUES(?1,?2,?3,?4)",
            params![
                run.as_str(),
                earlier.as_str(),
                later.as_str(),
                comparison.encode().ok_or(InvalidRecord)?
            ],
        )
        .map_err(|_| Unavailable)?;
        tx.commit().map_err(|_| Unavailable)
    }

    fn read_aws_profile_comparison(&self, run: &RunId) -> Result<Option<Comparison>, StorageError> {
        if !self.supports_aws_profile_comparisons()? {
            return Ok(None);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        Ok(self
            .aws_profile_comparison(&tx, run)?
            .map(|saved| saved.comparison))
    }

    fn list_aws_profile_comparisons(&self, after: Option<&RunId>) -> Result<Page, StorageError> {
        let mut window = Vec::new();
        if self.supports_aws_profile_comparisons()? {
            let tx = self
                .connection
                .unchecked_transaction()
                .map_err(|_| Corrupt)?;
            let sql = format!(
                "SELECT {COLUMNS} FROM aws_profile_comparisons WHERE run_id>?2 ORDER BY run_id LIMIT ?3"
            );
            let mut stmt = tx.prepare(&sql).map_err(|_| Corrupt)?;
            let mut rows = stmt
                .query(params![
                    MAX_BYTES,
                    after.map_or("", RunId::as_str),
                    PAGE_SIZE + 1
                ])
                .map_err(|_| Corrupt)?;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                let id = run_id(row, 0)?;
                window.push(self.decode_aws_profile_comparison(row)?.summary(&id));
            }
        }
        Page::from_window(window).ok_or(Corrupt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::local::upgrade;
    use ds_domain::{
        formats::{
            lineage::{
                aws_profiles::{AwsProfiles, ProfileSection, SourceProfile},
                Store as _,
            },
            CredentialValueKind, Format, FormatSnapshot, FormatStore,
        },
        graph::ValidationMode,
        snapshot::DOMAIN,
    };
    use serde_json::json;

    fn run(id: &str) -> RunId {
        RunId::parse(id).unwrap()
    }

    fn request(earlier: &str, later: &str, alignment: &[(u8, u8)]) -> Request {
        let pairs = alignment
            .iter()
            .map(|(earlier, later)| {
                json!({
                    "earlier": earlier, "later": later
                })
            })
            .collect::<Vec<_>>();
        Request::decode(
            &serde_json::to_vec(&json!({
                "schema_version": 1, "earlier": earlier, "later": later,
                "alignment": {"profiles": pairs}
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn report(date: &str) -> FormatLineage {
        FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                date,
                vec![(
                    Format::AwsSharedProfile,
                    CredentialValueKind::Reference.into(),
                )],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![
                    ProfileSection {
                        file: 0,
                        source: Some(SourceProfile::Selected { profile: 1 }),
                    },
                    ProfileSection {
                        file: 0,
                        source: None,
                    },
                ],
            },
        )
        .unwrap()
    }

    #[test]
    fn archive_revalidates_both_sources_and_the_continuation_row() {
        let mut catalog = SqliteGraphCatalog::in_memory(DOMAIN, ValidationMode::Catalog).unwrap();
        catalog.bind_test_domain();
        catalog
            .connection
            .execute_batch(include_str!(
                "../../../../migrations/sqlite/0004_history.sql"
            ))
            .unwrap();
        catalog
            .connection
            .execute("INSERT INTO local_identity VALUES(1,?1)", [&[1_u8; 32][..]])
            .unwrap();
        catalog
            .connection
            .pragma_update(None, "user_version", 2)
            .unwrap();
        let tx = catalog.connection.transaction().unwrap();
        upgrade(&tx).unwrap();
        tx.commit().unwrap();
        catalog.persistent = true;

        let earlier = report("2026-03-01T00:00:00Z");
        let later = report("2026-03-02T00:00:00Z");
        for (id, report) in [("early", &earlier), ("late", &later), ("late-copy", &later)] {
            catalog.put_format(&run(id), report.format()).unwrap();
            catalog.put_format_lineage(&run(id), report).unwrap();
        }
        catalog
            .connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; DROP TABLE gradle_workload_comparisons; DROP TABLE gnupg_ownertrust_comparisons; DROP TABLE gnupg_ownertrust_reviews; DROP TABLE gnupg_keyring_comparisons; DROP TABLE aws_profile_comparisons; PRAGMA user_version=36;")
            .unwrap();
        let archive = run("archive1");
        assert!(catalog
            .read_aws_profile_comparison(&archive)
            .unwrap()
            .is_none());
        assert!(matches!(
            catalog.save_aws_profile_comparison(&archive, request("early", "late", &[])),
            Err(InvalidRecord)
        ));
        let tx = catalog.connection.transaction().unwrap();
        upgrade(&tx).unwrap();
        tx.commit().unwrap();
        assert!(matches!(
            catalog.save_aws_profile_comparison(&archive, request("early", "missing", &[])),
            Err(InvalidRecord)
        ));
        assert!(matches!(
            catalog.save_aws_profile_comparison(&archive, request("late", "early", &[])),
            Err(InvalidRecord)
        ));
        assert!(matches!(
            catalog.save_aws_profile_comparison(&archive, request("early", "late", &[(2, 0)])),
            Err(InvalidRecord)
        ));
        let alignment = [(0, 0), (1, 1)];
        for id in ["archive1", "archive2", "archive3", "archive4", "archive5"] {
            catalog
                .save_aws_profile_comparison(&run(id), request("early", "late", &alignment))
                .unwrap();
        }
        catalog
            .save_aws_profile_comparison(&archive, request("early", "late", &[(1, 1), (0, 0)]))
            .unwrap();
        assert!(matches!(
            catalog
                .save_aws_profile_comparison(&archive, request("early", "late-copy", &alignment)),
            Err(Conflict)
        ));
        assert!(matches!(
            catalog.save_aws_profile_comparison(&archive, request("early", "late", &[])),
            Err(Conflict)
        ));
        let expected =
            Stored::new(&request("early", "late", &alignment), [earlier, later]).unwrap();
        assert_eq!(
            catalog.read_aws_profile_comparison(&archive).unwrap(),
            Some(expected.comparison)
        );
        let first =
            serde_json::to_value(catalog.list_aws_profile_comparisons(None).unwrap()).unwrap();
        assert_eq!(first["runs"].as_array().unwrap().len(), PAGE_SIZE);
        assert_eq!(first["runs"][0]["paired_profiles"], 2);
        assert_eq!(first["next_after"], "archive4");
        let last = serde_json::to_value(
            catalog
                .list_aws_profile_comparisons(Some(&run("archive4")))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(last["runs"].as_array().unwrap().len(), 1);
        assert_eq!(last["runs"][0]["run"], "archive5");
        assert!(last["next_after"].is_null());
        catalog.verify().unwrap();

        let rewrite = "UPDATE aws_profile_comparisons SET later_report_id='late-copy' WHERE run_id='archive5'";
        assert!(catalog.connection.execute(rewrite, []).is_err());
        catalog
            .connection
            .execute("DROP TRIGGER aws_profile_comparison_no_update", [])
            .unwrap();
        catalog.connection.execute(rewrite, []).unwrap();
        assert!(catalog
            .read_aws_profile_comparison(&archive)
            .unwrap()
            .is_some());
        assert!(matches!(
            catalog.read_aws_profile_comparison(&run("archive5")),
            Err(Corrupt)
        ));
        assert!(matches!(
            catalog.list_aws_profile_comparisons(None),
            Err(Corrupt)
        ));
        assert!(matches!(catalog.verify(), Err(Corrupt)));

        catalog
            .connection
            .execute(
                "UPDATE aws_profile_comparisons SET later_report_id='late' WHERE run_id='archive5'",
                [],
            )
            .unwrap();
        let changed = report("2026-03-03T00:00:00Z");
        catalog
            .connection
            .execute_batch(
                "DROP TRIGGER format_lineage_no_update; DROP TRIGGER format_snapshots_no_update;",
            )
            .unwrap();
        catalog
            .connection
            .execute(
                "UPDATE format_snapshots SET snapshot=?1 WHERE run_id='late'",
                [changed.format().encode().unwrap()],
            )
            .unwrap();
        catalog
            .connection
            .execute(
                "UPDATE format_lineage SET snapshot=?1 WHERE run_id='late'",
                [changed.encode().unwrap()],
            )
            .unwrap();
        assert_eq!(
            catalog.read_format_lineage(&run("late")).unwrap(),
            Some(changed)
        );
        assert!(matches!(
            catalog.read_aws_profile_comparison(&archive),
            Err(Corrupt)
        ));
        assert!(matches!(catalog.verify(), Err(Corrupt)));
    }
}
