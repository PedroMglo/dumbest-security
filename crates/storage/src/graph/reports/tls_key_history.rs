//! Local filesystem evidence for two explicitly selected TLS declarations.
use super::{ReportTable, SqliteGraphCatalog};
use crate::{
    graph::moves::HistoryOptions,
    StorageError::{self, Corrupt, InvalidRecord},
};
pub use ds_domain::x509::tls_key_history::{TlsConfigurationKind, TlsKeyFileHistory};
use ds_domain::{
    file_objects::history::{AtPath, Capture, FileObservation},
    x509::{
        tls_key_history::{Comparison, ObjectEvidence, Selection, Snapshot},
        DeclaredTlsKeyFile, TlsFileTarget, TlsKeyRole,
    },
    RunId,
};

fn select<S>(
    capture: &Capture,
    declarations: &[DeclaredTlsKeyFile<S>],
    position: u16,
) -> Result<(Selection, TlsKeyRole), StorageError> {
    let file = declarations
        .iter()
        .find(|file| file.declaration == position)
        .ok_or(InvalidRecord)?;
    let TlsFileTarget::Selected { ordinal, .. } = file.target else {
        return Err(InvalidRecord);
    };
    Ok((
        Selection {
            capture: capture.clone(),
            declaration: position,
            ordinal,
        },
        file.role,
    ))
}

impl SqliteGraphCatalog {
    pub fn review_tls_key_file_history(
        &self,
        archive: &RunId,
        configuration: TlsConfigurationKind,
        declarations: [u16; 2],
    ) -> Result<TlsKeyFileHistory, StorageError> {
        self.tls_key_file_history(archive, configuration, declarations)
            .map(|(history, _)| history)
    }

    pub fn tls_key_file_history_snapshot(
        &self,
        archive: &RunId,
        configuration: TlsConfigurationKind,
        declarations: [u16; 2],
    ) -> Result<Snapshot, StorageError> {
        let (history, comparison) =
            self.tls_key_file_history(archive, configuration, declarations)?;
        Snapshot::new(history, comparison).ok_or(Corrupt)
    }

    fn tls_key_file_history(
        &self,
        archive: &RunId,
        configuration: TlsConfigurationKind,
        [left, right]: [u16; 2],
    ) -> Result<(TlsKeyFileHistory, Comparison), StorageError> {
        let table = match configuration {
            TlsConfigurationKind::Apache => ReportTable::ApacheTlsComparison,
            TlsConfigurationKind::Nginx => ReportTable::NginxTlsComparison,
        };
        if !self.supports_report(table)? {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let bytes = table.stored(&tx, archive)?.ok_or(InvalidRecord)?;
        let (scans, (earlier, role), (later, later_role), comparison) = match configuration {
            TlsConfigurationKind::Apache => {
                let (comparison, scans) = self.checked_apache_tls_comparison(&tx, &bytes)?;
                let report = comparison.report().ok_or(Corrupt)?;
                (
                    scans,
                    select(
                        report.earlier.capture,
                        &report.earlier.declared_key_files,
                        left,
                    )?,
                    select(
                        report.later.capture,
                        &report.later.declared_key_files,
                        right,
                    )?,
                    Comparison::Apache {
                        certificate_comparison: Box::new(comparison),
                    },
                )
            }
            TlsConfigurationKind::Nginx => {
                let (comparison, scans) = self.checked_nginx_tls_comparison(&tx, &bytes, None)?;
                let report = comparison.report().ok_or(Corrupt)?;
                (
                    scans,
                    select(
                        report.earlier.capture,
                        &report.earlier.declared_key_files,
                        left,
                    )?,
                    select(
                        report.later.capture,
                        &report.later.declared_key_files,
                        right,
                    )?,
                    Comparison::Nginx {
                        certificate_comparison: Box::new(comparison),
                    },
                )
            }
        };
        if role != later_role || earlier.capture.sequence >= later.capture.sequence {
            return Err(InvalidRecord);
        }
        let through = later.capture.sequence;
        // The archive binds the exact target. Restrict the history window to its sequence.
        let history = self.file_object_history_in(
            &tx,
            &scans[0],
            earlier.ordinal,
            HistoryOptions {
                through: Some(through),
                after: Some(through - 1),
                ..HistoryOptions::default()
            },
        )?;
        if history.origin != earlier.capture {
            return Err(Corrupt);
        }
        let (same_recorded_location, object) = if let Some(entry) = history.items.first() {
            if entry.capture != later.capture {
                return Err(Corrupt);
            }
            let location = entry
                .location
                .as_ref()
                .filter(|location| location.position.ordinal == later.ordinal);
            let object = match entry.object {
                FileObservation::Matched {
                    position,
                    metadata_changed,
                    modified_time_changed,
                    ..
                } if position.ordinal == later.ordinal => ObjectEvidence::MatchingTag {
                    metadata_changed,
                    modified_time_changed,
                },
                FileObservation::Unavailable { reason } => ObjectEvidence::Unavailable { reason },
                FileObservation::Ambiguous => ObjectEvidence::Ambiguous,
                _ if location.is_some_and(|location| location.object == AtPath::DifferentTag) => {
                    ObjectEvidence::DifferentTagAtSamePath
                }
                _ => ObjectEvidence::NoSelectedMatch,
            };
            (Some(location.is_some()), object)
        } else {
            (None, ObjectEvidence::DifferentScanScope)
        };
        Ok((
            TlsKeyFileHistory {
                configuration,
                role,
                earlier,
                later,
                same_recorded_location,
                object,
            },
            comparison,
        ))
    }
}
