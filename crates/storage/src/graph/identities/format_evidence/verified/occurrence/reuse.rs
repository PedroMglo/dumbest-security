//! Approve source reads against exact tracked versions in the local catalog.
use super::{check_version, nanos, review::capture, version, SqliteGraphCatalog};
use crate::{
    graph::{local::VERIFIED_FORMAT_ORIGINS_VERSION, reviews::ordinal, GraphStoragePort},
    StorageError::{self, Corrupt, InvalidRecord},
};
use ds_domain::{
    credential_reuse::{capture_order, RecordedCapture, RecordedOrigins, MAX_RECORDS},
    file_objects::history::Capture,
    formats::{
        lineage_file_limit, MAX_APACHE_TLS_CONFIG_BYTES, MAX_FORMAT_INPUT_BYTES,
        MAX_NGINX_TLS_CONFIG_BYTES, MAX_OPENVPN_CONFIG_BYTES, MAX_POSTGRES_TLS_CONFIG_BYTES,
        MAX_SAMPLES, MAX_SSH_KRL_LINEAGE_BYTES,
    },
    keepass::RecordedKeepassSource,
    kubernetes, openpgp,
    scan_lineage::ReferenceReceipt,
    snapshot::{Snapshot, DOMAIN},
    ssh, x509, RunId,
};
use ds_isolation::FileVersion;
use rusqlite::Connection;
use std::{collections::BTreeSet, path::Path};

pub struct OccurrenceFileInput<'a> {
    pub occurrence: &'a str,
    pub path: &'a Path,
}

pub type OccurrenceReuseInput<'a> = OccurrenceFileInput<'a>;
type ApprovedCaptureFiles = (Capture, Vec<u32>);

pub struct VerifiedReuseSelection {
    pub captured_at: [String; 2],
    pub origins: RecordedOrigins,
}

pub struct ApprovedOpenPgpReview {
    pub selection: ApprovedCaptureFiles,
    pub through: i64,
    pub receipt: Option<ReferenceReceipt>,
}

impl SqliteGraphCatalog {
    pub fn check_occurrence_keepass_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<RecordedKeepassSource, StorageError> {
        let selection_fits = keepass_sizes_fit(files.iter());
        self.with_occurrence_files(
            run,
            inputs,
            files,
            observed_at,
            selection_fits,
            keepass_source,
        )
    }

    pub fn check_occurrence_format_lineage_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs(run, inputs, files, observed_at, MAX_FORMAT_INPUT_BYTES)
    }

    pub fn check_occurrence_kubernetes_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = kubernetes::recorded_sizes_fit(files.iter().map(FileVersion::size));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_apache_tls_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs(
            run,
            inputs,
            files,
            observed_at,
            MAX_APACHE_TLS_CONFIG_BYTES,
        )
    }

    pub fn check_occurrence_postgres_tls_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs(
            run,
            inputs,
            files,
            observed_at,
            MAX_POSTGRES_TLS_CONFIG_BYTES,
        )
    }

    pub fn check_occurrence_nginx_tls_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs(
            run,
            inputs,
            files,
            observed_at,
            MAX_NGINX_TLS_CONFIG_BYTES,
        )
    }

    pub fn check_occurrence_nginx_tls_with_prefixes(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs_with_prefixes(
            run,
            inputs,
            files,
            observed_at,
            [MAX_NGINX_TLS_CONFIG_BYTES, x509::MAX_PEM_BUNDLE_BYTES],
        )
    }

    pub fn check_occurrence_ssh_config_with_prefixes(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs_with_prefixes(
            run,
            inputs,
            files,
            observed_at,
            [MAX_FORMAT_INPUT_BYTES, MAX_SSH_KRL_LINEAGE_BYTES],
        )
    }

    fn check_format_lineage_inputs_with_prefixes(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
        [config_limit, target_limit]: [usize; 2],
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = (1..=MAX_SAMPLES).contains(&files.len())
            && files[0].size() <= config_limit as u64
            && files[1..]
                .iter()
                .all(|file| file.size() <= target_limit as u64);
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_openvpn_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        self.check_format_lineage_inputs(run, inputs, files, observed_at, MAX_OPENVPN_CONFIG_BYTES)
    }

    fn check_format_lineage_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
        config_limit: usize,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = (1..=MAX_SAMPLES).contains(&files.len())
            && files.iter().enumerate().all(|(position, file)| {
                file.size() <= lineage_file_limit(config_limit, position) as u64
            });
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_ssh_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<(Capture, Vec<u32>), StorageError> {
        let sizes_fit = ssh::recorded_sizes_fit(files.iter().map(FileVersion::size))
            && files.iter().all(|file| file.size() > 0);
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_openpgp_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = openpgp::recorded_sizes_fit(files.iter().map(FileVersion::size));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_openpgp_source(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<(ApprovedCaptureFiles, Snapshot), StorageError> {
        let sizes_fit = openpgp::recorded_sizes_fit(files.iter().map(FileVersion::size));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, |selection| {
            Ok((selection, self.snapshot_record(run)?.ok_or(Corrupt)?))
        })
    }

    pub fn check_occurrence_openpgp_workloads(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
        references_through: Option<i64>,
    ) -> Result<ApprovedOpenPgpReview, StorageError> {
        let sizes_fit = openpgp::recorded_sizes_fit(files.iter().map(FileVersion::size));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, |selection| {
            let through = self.workload_watermark(references_through)?;
            let saved = self.load_graph(run)?.ok_or(Corrupt)?;
            let receipt = self.reference_receipt_at(run, through, &saved)?;
            Ok(ApprovedOpenPgpReview {
                selection,
                through,
                receipt,
            })
        })
    }

    pub fn check_occurrence_certificate_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = certificate_sizes_fit(files.iter());
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_certificate_bundle(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let sizes_fit = matches!(files, [file]
            if (1..=x509::MAX_PEM_BUNDLE_BYTES as u64).contains(&file.size()));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    pub fn check_occurrence_x509_request_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
    ) -> Result<x509::request::RecordedSources, StorageError> {
        let sizes_fit = files.len() == 2
            && files
                .iter()
                .all(|file| (1..=x509::request::MAX_FILE_BYTES as u64).contains(&file.size()));
        self.with_occurrence_files(
            run,
            inputs,
            files,
            observed_at,
            sizes_fit,
            |(capture, ordinals)| {
                let [request_ordinal, certificate_ordinal] =
                    ordinals.try_into().map_err(|_| Corrupt)?;
                Ok(x509::request::RecordedSources {
                    capture,
                    request_ordinal,
                    certificate_ordinal,
                })
            },
        )
    }

    pub fn check_occurrence_certificate_and_crl_inputs(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        certificate_files: usize,
        observed_at: &str,
    ) -> Result<ApprovedCaptureFiles, StorageError> {
        let (certificates, crls) = files
            .split_at_checked(certificate_files)
            .ok_or(InvalidRecord)?;
        let sizes_fit = certificate_sizes_fit(certificates.iter())
            && x509::recorded_crl_sizes_fit(crls.iter().map(FileVersion::size));
        self.with_occurrence_files(run, inputs, files, observed_at, sizes_fit, Ok)
    }

    fn with_occurrence_files<T>(
        &self,
        run: &RunId,
        inputs: &[OccurrenceFileInput<'_>],
        files: &[FileVersion],
        observed_at: &str,
        sizes_fit: bool,
        read: impl FnOnce(ApprovedCaptureFiles) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        if !self.persistent
            || self.domain != DOMAIN
            || inputs.len() != files.len()
            || !sizes_fit
            || version(&self.connection)? < VERIFIED_FORMAT_ORIGINS_VERSION
        {
            return Err(InvalidRecord);
        }
        let observed_ns = nanos(observed_at)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        read(check_capture_files(
            &tx,
            run,
            inputs,
            files.iter(),
            observed_ns,
        )?)
    }

    pub fn check_occurrence_certificate_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
            certificate_sizes_fit(versions.iter().copied())
        })
    }

    pub fn check_occurrence_certificate_bundle_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
            matches!(versions, [file]
                if (1..=x509::MAX_PEM_BUNDLE_BYTES as u64).contains(&file.size()))
        })
    }

    pub fn check_occurrence_kubernetes_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
            kubernetes::recorded_sizes_fit(versions.iter().map(|version| version.size()))
        })
    }

    pub fn check_occurrence_ssh_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
            ssh::recorded_sizes_fit(versions.iter().map(|version| version.size()))
        })
    }

    pub fn check_occurrence_openpgp_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
            openpgp::recorded_sizes_fit(versions.iter().map(|version| version.size()))
        })
    }

    pub fn check_occurrence_keepass_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
    ) -> Result<[RecordedKeepassSource; 2], StorageError> {
        let [earlier, later] =
            self.check_occurrence_file_pair(selection, files, observed_at, |versions| {
                keepass_sizes_fit(versions.iter().copied())
            })?;
        Ok([keepass_source(earlier)?, keepass_source(later)?])
    }

    pub(super) fn check_occurrence_file_pair(
        &self,
        selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
        files: &[&FileVersion],
        observed_at: [&str; 2],
        sizes_fit: impl Fn(&[&FileVersion]) -> bool,
    ) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
        if !self.persistent
            || self.domain != DOMAIN
            || version(&self.connection)? < VERIFIED_FORMAT_ORIGINS_VERSION
        {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        check_capture_file_pair(&tx, selection, files, observed_at, sizes_fit)
    }

    pub fn check_occurrence_reuse_inputs(
        &self,
        selection: [(&RunId, &[OccurrenceReuseInput<'_>]); 2],
        files: &[FileVersion],
        compared_at: &str,
    ) -> Result<VerifiedReuseSelection, StorageError> {
        let [(first_run, first), (second_run, second)] = selection;
        if !self.persistent
            || self.domain != DOMAIN
            || first_run == second_run
            || first.is_empty()
            || second.is_empty()
            || first.len() + second.len() != files.len()
            || files.len() > MAX_RECORDS
            || files
                .iter()
                .any(|file| file.size() > MAX_FORMAT_INPUT_BYTES as u64)
            || version(&self.connection)? < VERIFIED_FORMAT_ORIGINS_VERSION
        {
            return Err(InvalidRecord);
        }
        let observed_ns = nanos(compared_at)?;
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (first_versions, second_versions) = files.split_at(first.len());
        let check = |run: &RunId, inputs: &[OccurrenceReuseInput<'_>], versions: &[FileVersion]| {
            let (capture, ordinals) =
                check_capture_files(&tx, run, inputs, versions.iter(), observed_ns)?;
            Ok((
                capture.completed_at,
                RecordedCapture {
                    sequence: capture.sequence,
                    candidates: capture.candidates,
                    ordinals,
                },
            ))
        };
        let (earlier_at, earlier) = check(first_run, first, first_versions)?;
        let (later_at, later) = check(second_run, second, second_versions)?;
        capture_order(&earlier_at, &later_at, compared_at).ok_or(InvalidRecord)?;
        Ok(VerifiedReuseSelection {
            captured_at: [earlier_at, later_at],
            origins: RecordedOrigins { earlier, later },
        })
    }
}

fn keepass_sizes_fit<'a>(mut files: impl ExactSizeIterator<Item = &'a FileVersion>) -> bool {
    (1..=2).contains(&files.len()) && files.all(|file| file.size() > 0)
}

fn keepass_source(
    (capture, ordinals): ApprovedCaptureFiles,
) -> Result<RecordedKeepassSource, StorageError> {
    Ok(RecordedKeepassSource {
        capture,
        vault_ordinal: *ordinals.first().ok_or(InvalidRecord)?,
        key_file_ordinal: ordinals.get(1).copied(),
    })
}

fn certificate_sizes_fit<'a>(mut files: impl ExactSizeIterator<Item = &'a FileVersion>) -> bool {
    (1..=x509::MAX_ITEMS).contains(&files.len())
        && files
            .try_fold(0u64, |total, file| {
                (file.size() > 0).then_some(())?;
                total.checked_add(file.size())
            })
            .is_some_and(|size| size <= x509::MAX_BUNDLE_BYTES as u64)
}

pub(super) fn check_capture_file_pair(
    db: &Connection,
    selection: [(&RunId, &[OccurrenceFileInput<'_>]); 2],
    files: &[&FileVersion],
    observed_at: [&str; 2],
    sizes_fit: impl Fn(&[&FileVersion]) -> bool,
) -> Result<[ApprovedCaptureFiles; 2], StorageError> {
    let [(first_run, first), (second_run, second)] = selection;
    if first_run == second_run || first.len() + second.len() != files.len() {
        return Err(InvalidRecord);
    }
    let (first_versions, second_versions) = files.split_at(first.len());
    let [first_at, second_at] = [nanos(observed_at[0])?, nanos(observed_at[1])?];
    if first_at >= second_at || !sizes_fit(first_versions) || !sizes_fit(second_versions) {
        return Err(InvalidRecord);
    }
    let earlier = check_capture_files(
        db,
        first_run,
        first,
        first_versions.iter().copied(),
        first_at,
    )?;
    let later = check_capture_files(
        db,
        second_run,
        second,
        second_versions.iter().copied(),
        second_at,
    )?;
    if earlier.0.sequence >= later.0.sequence {
        return Err(InvalidRecord);
    }
    capture_order(
        &earlier.0.completed_at,
        &later.0.completed_at,
        observed_at[1],
    )
    .ok_or(InvalidRecord)?;
    Ok([earlier, later])
}

pub(super) fn check_capture_files<'a>(
    db: &Connection,
    run: &RunId,
    inputs: &[OccurrenceFileInput<'_>],
    files: impl Iterator<Item = &'a FileVersion>,
    observed_ns: i64,
) -> Result<(Capture, Vec<u32>), StorageError> {
    let (capture, _) = capture(db, run)?;
    let mut seen = BTreeSet::new();
    let ordinals = inputs
        .iter()
        .zip(files)
        .map(|(input, file)| {
            let position = ordinal(input.occurrence)?;
            if !seen.insert(position) || position >= capture.candidates {
                return Err(InvalidRecord);
            }
            check_version(
                db,
                run.as_str(),
                position,
                input.path,
                observed_ns,
                file,
                None,
            )?;
            Ok(position)
        })
        .collect::<Result<Vec<_>, StorageError>>()?;
    Ok((capture, ordinals))
}
