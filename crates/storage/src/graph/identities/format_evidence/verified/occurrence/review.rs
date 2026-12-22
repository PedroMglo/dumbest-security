//! Review the most recent verified report for each occurrence at a pinned cutoff.
use super::{read_evidence, version, SqliteGraphCatalog, OCCURRENCE_HEADER_VERSION};
use crate::{
    graph::{identities::WorkloadReferences, GraphStoragePort},
    StorageError::{self, Corrupt, InvalidRecord, Unavailable},
};
use ds_domain::{
    coverage::{Summary, MAX_PLAN_PARTITIONS, MAX_PLAN_STREAM_PAGES, MAX_PLAN_STREAM_PARTITIONS},
    credential_reuse::transfer::Source as ReuseSource,
    file_objects::history::{Capture, Position},
    formats::{
        lineage::{
            ansible_vault_workloads::Review as AnsibleVaultWorkloadReview,
            apache_auth_workloads::Review as ApacheAuthWorkloadReview,
            aws_profile_workloads::Review as AwsProfileWorkloadReview,
            cargo_registry_workloads::Review as CargoRegistryWorkloadReview,
            compose_workloads::Review as ComposeWorkloadReview,
            git_credential_workloads::Review as GitCredentialWorkloadReview,
            google_external_account_workloads::{
                comparison::{
                    CatalogRequest as GoogleComparisonRequest, Comparison as GoogleComparison,
                },
                Review as GoogleExternalAccountWorkloadReview,
            },
            gradle_workloads::{
                comparison::{
                    storage::ReplayRequest as GradleReplayRequest, Comparison as GradleComparison,
                },
                Review as GradleWorkloadReview,
            },
            kubeconfig_workloads::Review as KubeconfigWorkloadReview,
            maven_workloads::Review as MavenWorkloadReview,
            networkmanager_workloads::Review as NetworkManagerWorkloadReview,
            nginx_proxy_tls_workloads::Review as NginxProxyTlsWorkloadReview,
            npm_workloads::Review as NpmWorkloadReview,
            openvpn_workloads::Review as OpenVpnWorkloadReview,
            pip_tls_workloads::Review as PipTlsWorkloadReview,
            ssh_config_workloads::Review as SshConfigWorkloadReview,
            systemd_workloads::Review as SystemdWorkloadReview,
            transfer::Source as FormatLineageSource,
            FormatLineage,
        },
        occurrence_review::{
            transfer::ReviewRequest as OccurrenceReviewRequest, Assessment, CaptureAssessment,
            Coverage, CredentialSurvey, Entry, EvidenceMatches, Filter, Observation, Page, ReadGap,
            Window, PAGE_SIZE,
        },
        FormatEvidence,
    },
    keepass::{
        workloads::{
            comparison::{storage as keepass_store, Comparison as KeepassWorkloadComparison},
            transfer::Source as KeepassSource,
            Review as KeepassWorkloadReview,
        },
        KeepassSnapshot,
    },
    openpgp::{
        gnupg, workloads::transfer::PairSource as OpenPgpPairSource, OpenPgpSnapshot,
        RecordedOpenPgpInventory,
    },
    scan_lineage::ReferenceReceipt,
    snapshot::{Profile, DOMAIN, MAX_PROFILES},
    ssh::{
        configuration as ssh_configuration, known_hosts,
        workloads::{
            transfer::{PairSource as SshPairSource, Source as SshSource},
            Review as SshWorkloadReview, ReviewRequest,
        },
        RecordedSshSources, SshSnapshot,
    },
    x509::{
        apache_tls::{
            comparison as apache_tls_comparison, revocation as apache_crls,
            Review as ApacheTlsReview,
        },
        java_tls::workloads::{
            comparison::{storage as java_store, Comparison as JavaComparison},
            Review as JavaReview,
        },
        nginx_tls,
        postgres_tls::Review as PostgresTlsReview,
        systemd,
        workloads::{transfer::ProofSource, Review as X509WorkloadReview},
        TlsWorkloadRequest, X509Snapshot,
    },
    RunId,
};
use rusqlite::{params, Connection, OptionalExtension, Row};
use std::collections::BTreeSet;

struct TlsWorkloadInputs {
    lineage: FormatLineage,
    proof: X509Snapshot,
    scan: RunId,
    through: i64,
    receipt: Option<ReferenceReceipt>,
}

fn capture_observations(db: &Connection) -> Result<String, StorageError> {
    let extended = super::extended_read_column(db)?;
    Ok(format!("SELECT l.ordinal,l.profile,c.ordinal IS NOT NULL,l.size_bytes,v.sequence,v.format_run_id,{extended}
 FROM locations l
 LEFT JOIN file_object_changes c ON c.snapshot_id=l.snapshot_id AND c.ordinal=l.ordinal
 LEFT JOIN verified_occurrence_formats v ON v.sequence=(
     SELECT sequence FROM verified_occurrence_formats
     WHERE snapshot_id=l.snapshot_id AND ordinal=l.ordinal AND sequence<=?2
     ORDER BY sequence DESC LIMIT 1)
 WHERE l.snapshot_id=?1 ORDER BY l.ordinal"))
}

#[derive(Default)]
pub struct CaptureEvidenceCounts {
    pub matching_occurrences: usize,
    pub matching_prefixes: usize,
    pub reads: CaptureReadCoverage,
    pub profile_reads: Option<CaptureReadCoverage>,
}

#[derive(Clone, Copy, Default)]
pub struct CaptureReadCoverage {
    pub prefix_observed: u32,
    pub coverage: Coverage,
}

impl CaptureReadCoverage {
    fn record(&mut self, observation: Option<&Observation>, prefix: bool) {
        if let Some(observation) = observation {
            self.coverage.record(observation);
        } else {
            self.coverage.observed += 1;
        }
        self.prefix_observed += u32::from(prefix);
    }
}

fn observation_at(
    db: &Connection,
    capture: &Capture,
    row: &Row<'_>,
    through: i64,
    allows_prefix: bool,
    include_sample: bool,
) -> Result<Option<Observation>, StorageError> {
    let tracked: bool = row.get(2).map_err(|_| Corrupt)?;
    let size: u64 = row.get(3).map_err(|_| Corrupt)?;
    let within_limit = !super::prefix_only_size(size);
    let sequence: Option<i64> = row.get(4).map_err(|_| Corrupt)?;
    let observation = match (sequence, tracked, within_limit) {
        (Some(sequence), true, _)
            if (1..=through).contains(&sequence) && (within_limit || allows_prefix) =>
        {
            let extended = row.get(6).map_err(|_| Corrupt)?;
            let prefix_only = super::observed_prefix(size, extended, allows_prefix)?;
            if !include_sample {
                return Ok(None);
            }
            let evidence = read_evidence(
                db,
                &capture.completed_at,
                sequence,
                row.get(5).map_err(|_| Corrupt)?,
                prefix_only,
                extended,
            )?;
            Observation::Observed {
                sequence,
                sample: evidence.sample,
            }
        }
        (Some(_), _, _) => return Err(Corrupt),
        (None, false, _) => Observation::Untracked,
        (None, true, false) => Observation::AboveReadLimit,
        (None, true, true) => Observation::AwaitingObservation,
    };
    Ok(Some(observation))
}

pub(super) fn capture(db: &Connection, run: &RunId) -> Result<(Capture, u64), StorageError> {
    capture_in_domain(db, run, DOMAIN)
}

pub(super) fn capture_in_domain(
    db: &Connection,
    run: &RunId,
    domain: &str,
) -> Result<(Capture, u64), StorageError> {
    let (capture, summary) = capture_summary_in_domain(db, run, domain)?;
    Ok((capture, summary.unprofiled_candidates.unwrap_or(0)))
}

pub(super) fn capture_summary_in_domain(
    db: &Connection,
    run: &RunId,
    domain: &str,
) -> Result<(Capture, Summary), StorageError> {
    let (sequence, completed_at, bytes): (i64, String, Vec<u8>) = db.query_row(
        "SELECT sequence,completed_at,summary FROM history WHERE snapshot_id=?1 AND domain_id=?2",
        params![run.as_str(), domain], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional().map_err(|_| Corrupt)?.ok_or(InvalidRecord)?;
    let summary = Summary::decode(&bytes).ok_or(Corrupt)?;
    if summary.unique_candidates > MAX_PROFILES as u64 {
        return Err(Corrupt);
    }
    Ok((
        Capture {
            sequence,
            completed_at,
            complete: summary.complete_within_requested_scope,
            profile_registry_version: summary.profile_registry_version,
            candidates: summary.unique_candidates as u32,
        },
        summary,
    ))
}

pub(super) fn recorded_source_run(
    db: &Connection,
    expected: &Capture,
    ordinals: impl Iterator<Item = u32>,
) -> Result<RunId, StorageError> {
    let run = tracked_source_run(db, expected.sequence, ordinals)?;
    let (original, _) = capture(db, &run)?;
    if &original != expected {
        return Err(InvalidRecord);
    }
    Ok(run)
}

fn tracked_source_run(
    db: &Connection,
    sequence: i64,
    ordinals: impl Iterator<Item = u32>,
) -> Result<RunId, StorageError> {
    let run: String = db
        .query_row(
            "SELECT snapshot_id FROM history WHERE sequence=?1 AND domain_id=?2",
            params![sequence, DOMAIN],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| Corrupt)?
        .ok_or(InvalidRecord)?;
    let run = RunId::parse(&run).ok_or(Corrupt)?;
    let mut tracked = db
        .prepare("SELECT 1 FROM file_object_changes WHERE snapshot_id=?1 AND ordinal=?2")
        .map_err(|_| Corrupt)?;
    for ordinal in ordinals {
        if !tracked
            .exists(params![run.as_str(), ordinal])
            .map_err(|_| Corrupt)?
        {
            return Err(InvalidRecord);
        }
    }
    Ok(run)
}

impl SqliteGraphCatalog {
    pub fn export_kubernetes_source(
        &self,
        report: &RunId,
        scan_run: u32,
    ) -> Result<ds_domain::kubernetes::transfer::Source, StorageError> {
        use ds_domain::kubernetes::transfer::Source;

        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let report = self.kubernetes_record(report)?.ok_or(InvalidRecord)?;
        let scan = self.kubernetes_source_scan(&tx, &report)?;
        Source::new(scan_run, scan, report).ok_or(InvalidRecord)
    }

    fn kubernetes_source_scan(
        &self,
        db: &Connection,
        report: &ds_domain::kubernetes::Snapshot,
    ) -> Result<ds_domain::snapshot::Snapshot, StorageError> {
        let source = report.recorded_sources().ok_or(InvalidRecord)?;
        let run = recorded_source_run(db, &source.capture, source.ordinals.iter().copied())?;
        self.snapshot_record(&run)?.ok_or(Corrupt)
    }

    pub fn export_kubernetes_comparison_source(
        &self,
        report: &RunId,
        scan_runs: [u32; 2],
    ) -> Result<ds_domain::kubernetes::comparison::transfer::Source, StorageError> {
        use ds_domain::kubernetes::comparison::transfer::Source;

        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let comparison = self
            .kubernetes_comparison_record(report)?
            .ok_or(InvalidRecord)?;
        let [earlier, later] = comparison.endpoints();
        let scans = [
            self.kubernetes_source_scan(&tx, earlier)?,
            self.kubernetes_source_scan(&tx, later)?,
        ];
        Source::new(scan_runs, scans, comparison).ok_or(InvalidRecord)
    }

    pub fn export_reuse_source(
        &self,
        report: &RunId,
        scan_runs: [u32; 2],
    ) -> Result<ReuseSource, StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let report = self.reuse_record(report)?.ok_or(InvalidRecord)?;
        let origins = report.recorded_origins().ok_or(InvalidRecord)?;
        let scan = |origin: &ds_domain::credential_reuse::RecordedCapture| {
            let run = tracked_source_run(&tx, origin.sequence, origin.ordinals.iter().copied())?;
            self.snapshot_record(&run)?.ok_or(Corrupt)
        };
        let scans = [scan(&origins.earlier)?, scan(&origins.later)?];
        ReuseSource::new(scan_runs, scans, report).ok_or(InvalidRecord)
    }
    pub fn export_format_lineage_source(
        &self,
        report: &RunId,
        scan_run: u32,
    ) -> Result<FormatLineageSource, StorageError> {
        if scan_run == 0 {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (lineage, run) = self.format_lineage_source_in(&tx, report)?;
        let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
        FormatLineageSource::new(scan_run, scan, lineage).ok_or(InvalidRecord)
    }

    pub fn review_npm_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<NpmWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        NpmWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_kubeconfig_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<KubeconfigWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        KubeconfigWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_maven_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<MavenWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        MavenWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_pip_tls_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<PipTlsWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        PipTlsWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_nginx_proxy_tls_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<NginxProxyTlsWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        NginxProxyTlsWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_aws_profile_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<AwsProfileWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        AwsProfileWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_gradle_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<GradleWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        GradleWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_git_credential_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<GitCredentialWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        GitCredentialWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_ansible_vault_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<AnsibleVaultWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        AnsibleVaultWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_openvpn_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<OpenVpnWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        OpenVpnWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_networkmanager_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<NetworkManagerWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        NetworkManagerWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_compose_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<ComposeWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        ComposeWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_ssh_config_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<SshConfigWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        SshConfigWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_apache_auth_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<ApacheAuthWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        ApacheAuthWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_google_external_account_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<GoogleExternalAccountWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        GoogleExternalAccountWorkloadReview::new(lineage, request, through, receipt)
            .ok_or(InvalidRecord)
    }

    pub fn compare_google_external_account_workloads(
        &self,
        request: GoogleComparisonRequest,
    ) -> Result<GoogleComparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        request
            .compare(|report, request| {
                let (lineage, through, receipt) =
                    self.format_workload_inputs_in(&tx, report, request)?;
                GoogleExternalAccountWorkloadReview::new(lineage, request, through, receipt)
                    .ok_or(InvalidRecord)
            })?
            .ok_or(InvalidRecord)
    }

    pub fn review_systemd_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<SystemdWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs(report, request)?;
        SystemdWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_cargo_registry_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<CargoRegistryWorkloadReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.review_cargo_registry_workloads_in(&tx, report, request)
    }

    pub(in crate::graph) fn review_cargo_registry_workloads_in(
        &self,
        db: &Connection,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<CargoRegistryWorkloadReview, StorageError> {
        let (lineage, through, receipt) = self.format_workload_inputs_in(db, report, request)?;
        CargoRegistryWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn replay_gradle_workload_comparison(
        &self,
        archive: &RunId,
        sources: &GradleReplayRequest,
    ) -> Result<GradleComparison, StorageError> {
        use ds_domain::formats::lineage::gradle_workloads::comparison::storage::Store;

        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let comparison = self
            .read_gradle_workload_comparison(archive)?
            .ok_or(InvalidRecord)?;
        let [earlier_request, later_request] = comparison.replay_requests().ok_or(Corrupt)?;
        let [earlier_report, later_report] = sources.reports();
        let load = |report, request: &ReviewRequest| {
            let (lineage, through, receipt) =
                self.format_workload_inputs_in(&tx, report, request)?;
            GradleWorkloadReview::new(lineage, request, through, receipt).ok_or(InvalidRecord)
        };
        let earlier = load(earlier_report, &earlier_request)?;
        let later = load(later_report, &later_request)?;
        if !comparison.matches_reviews(&earlier, &later) {
            return Err(InvalidRecord);
        }
        tx.commit().map_err(|_| Corrupt)?;
        Ok(comparison)
    }

    fn format_workload_inputs(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<(FormatLineage, i64, Option<ReferenceReceipt>), StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.format_workload_inputs_in(&tx, report, request)
    }

    fn format_workload_inputs_in(
        &self,
        db: &Connection,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<(FormatLineage, i64, Option<ReferenceReceipt>), StorageError> {
        let through = self.workload_watermark(request.references_through)?;
        let (lineage, run) = self.format_lineage_source_in(db, report)?;
        let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&run, through, &saved)?;
        Ok((lineage, through, receipt))
    }

    fn format_lineage_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(FormatLineage, RunId), StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let lineage = self.format_lineage_record(report)?.ok_or(InvalidRecord)?;
        let sources = lineage.recorded_sources().ok_or(InvalidRecord)?;
        let run = recorded_source_run(db, &sources.capture, sources.ordinals.iter().copied())?;
        Ok((lineage, run))
    }

    pub fn review_ssh_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<SshWorkloadReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.workload_watermark(request.references_through)?;
        let (inventory, run) = self.ssh_source_in(&tx, report)?;
        let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&run, through, &saved)?;
        SshWorkloadReview::new(inventory, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_ssh_config_known_hosts(
        &self,
        configuration: &RunId,
        inventory: &RunId,
    ) -> Result<known_hosts::Review, StorageError> {
        self.review_ssh_configuration(
            configuration,
            inventory,
            ssh_configuration::Kind::KnownHosts,
        )
    }

    pub fn review_gnupg_keyrings(
        &self,
        configuration: &RunId,
        inventory: &RunId,
    ) -> Result<gnupg::Review, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (configuration, configuration_scan) =
            self.format_lineage_source_in(&tx, configuration)?;
        let inventory = self.openpgp_record(inventory)?.ok_or(InvalidRecord)?;
        let recorded = inventory.recorded_inventory().ok_or(InvalidRecord)?;
        let inventory_scan = recorded_source_run(
            &tx,
            &recorded.capture,
            recorded.files.iter().map(|file| file.ordinal),
        )?;
        if configuration_scan != inventory_scan {
            return Err(InvalidRecord);
        }
        gnupg::Review::new(configuration, inventory).ok_or(InvalidRecord)
    }

    pub fn compare_gnupg_keyrings(
        &self,
        earlier_configuration: &RunId,
        later_configuration: &RunId,
        key_pair: &RunId,
    ) -> Result<gnupg::comparison::Comparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.gnupg_comparison_in(&tx, [earlier_configuration, later_configuration, key_pair])
            .map(|(comparison, _)| comparison)
    }

    pub(in crate::graph) fn gnupg_comparison_in(
        &self,
        tx: &Connection,
        [earlier_configuration, later_configuration, key_pair]: [&RunId; 3],
    ) -> Result<(gnupg::comparison::Comparison, [RunId; 2]), StorageError> {
        let (earlier, earlier_run) = self.format_lineage_source_in(tx, earlier_configuration)?;
        let (later, later_run) = self.format_lineage_source_in(tx, later_configuration)?;
        let (key_pair, source_runs) = self.openpgp_pair_source_in(tx, key_pair)?;
        if source_runs != [earlier_run, later_run] {
            return Err(InvalidRecord);
        }
        let comparison =
            gnupg::comparison::Comparison::new(earlier, later, key_pair).ok_or(InvalidRecord)?;
        Ok((comparison, source_runs))
    }

    pub fn export_openpgp_pair_source(
        &self,
        report: &RunId,
        scan_runs: [u32; 2],
    ) -> Result<OpenPgpPairSource, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (pair, [earlier_run, later_run]) = self.openpgp_pair_source_in(&tx, report)?;
        let earlier = self.snapshot_record(&earlier_run)?.ok_or(Corrupt)?;
        let later = self.snapshot_record(&later_run)?.ok_or(Corrupt)?;
        OpenPgpPairSource::new(scan_runs, [earlier, later], pair).ok_or(InvalidRecord)
    }

    fn openpgp_pair_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(OpenPgpSnapshot, [RunId; 2]), StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let pair = self.openpgp_record(report)?.ok_or(InvalidRecord)?;
        let recorded = pair.recorded_pair_inventory().ok_or(InvalidRecord)?;
        let source = |inventory: &RecordedOpenPgpInventory| {
            recorded_source_run(
                db,
                &inventory.capture,
                inventory.files.iter().map(|file| file.ordinal),
            )
        };
        Ok((pair, [source(&recorded.earlier)?, source(&recorded.later)?]))
    }

    pub fn review_ssh_configuration(
        &self,
        configuration: &RunId,
        inventory: &RunId,
        kind: ssh_configuration::Kind,
    ) -> Result<ssh_configuration::Review, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (configuration, configuration_scan) =
            self.format_lineage_source_in(&tx, configuration)?;
        let (inventory, inventory_scan) = self.ssh_source_in(&tx, inventory)?;
        if configuration_scan != inventory_scan {
            return Err(InvalidRecord);
        }
        ssh_configuration::Review::new_for(kind, configuration, inventory).ok_or(InvalidRecord)
    }

    pub fn compare_ssh_config_known_hosts(
        &self,
        earlier_configuration: &RunId,
        later_configuration: &RunId,
        key_pair: &RunId,
    ) -> Result<known_hosts::comparison::Comparison, StorageError> {
        self.compare_ssh_configuration(
            earlier_configuration,
            later_configuration,
            key_pair,
            ssh_configuration::comparison::ComparisonKind::KnownHosts,
        )
    }

    pub fn compare_ssh_configuration(
        &self,
        earlier_configuration: &RunId,
        later_configuration: &RunId,
        key_pair: &RunId,
        kind: ssh_configuration::comparison::ComparisonKind,
    ) -> Result<ssh_configuration::comparison::Comparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (earlier, earlier_run) = self.format_lineage_source_in(&tx, earlier_configuration)?;
        let (later, later_run) = self.format_lineage_source_in(&tx, later_configuration)?;
        let (key_pair, source_runs) = self.ssh_pair_source_in(&tx, key_pair)?;
        if source_runs != [earlier_run, later_run] {
            return Err(InvalidRecord);
        }
        ssh_configuration::comparison::Comparison::new_for(kind, earlier, later, key_pair)
            .ok_or(InvalidRecord)
    }

    pub fn export_ssh_pair_source(
        &self,
        report: &RunId,
        scan_runs: [u32; 2],
    ) -> Result<SshPairSource, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (pair, [earlier_run, later_run]) = self.ssh_pair_source_in(&tx, report)?;
        let earlier = self.snapshot_record(&earlier_run)?.ok_or(Corrupt)?;
        let later = self.snapshot_record(&later_run)?.ok_or(Corrupt)?;
        SshPairSource::new(scan_runs, [earlier, later], pair).ok_or(InvalidRecord)
    }

    fn ssh_pair_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(SshSnapshot, [RunId; 2]), StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let pair = self.ssh_record(report)?.ok_or(InvalidRecord)?;
        let [earlier, later] = pair.recorded_capture_pair().ok_or(InvalidRecord)?;
        let capture_run = |source: &RecordedSshSources| {
            recorded_source_run(
                db,
                &source.capture,
                source.files.iter().map(|file| file.ordinal),
            )
        };
        let runs = [capture_run(earlier)?, capture_run(later)?];
        Ok((pair, runs))
    }

    pub fn export_ssh_source(
        &self,
        report: &RunId,
        scan_run: u32,
    ) -> Result<SshSource, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (inventory, run) = self.ssh_source_in(&tx, report)?;
        let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
        SshSource::new(scan_run, scan, inventory).ok_or(InvalidRecord)
    }

    fn ssh_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(SshSnapshot, RunId), StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let inventory = self.ssh_record(report)?.ok_or(InvalidRecord)?;
        let sources = inventory.recorded_sources().ok_or(InvalidRecord)?;
        let run = recorded_source_run(
            db,
            &sources.capture,
            sources.files.iter().map(|file| file.ordinal),
        )?;
        Ok((inventory, run))
    }

    pub fn review_keepass_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<KeepassWorkloadReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.review_keepass_workloads_in(&tx, report, request)
    }

    fn review_keepass_workloads_in(
        &self,
        db: &Connection,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<KeepassWorkloadReview, StorageError> {
        let through = self.workload_watermark(request.references_through)?;
        let (inventory, run) = self.keepass_source_in(db, report)?;
        let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&run, through, &saved)?;
        KeepassWorkloadReview::new(inventory, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn replay_keepass_workload_comparison(
        &self,
        archive: &RunId,
        sources: &keepass_store::ReplayRequest,
    ) -> Result<KeepassWorkloadComparison, StorageError> {
        use keepass_store::Store;

        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let comparison = self
            .read_keepass_workload_comparison(archive)?
            .ok_or(InvalidRecord)?;
        let entries = self
            .keepass_comparison_record(&sources.inventory_comparison)?
            .ok_or(InvalidRecord)?;
        let [earlier_request, later_request] = comparison.replay_requests().ok_or(Corrupt)?;
        let [earlier, later] = sources.inventories();
        let earlier = self.review_keepass_workloads_in(&tx, earlier, &earlier_request)?;
        let later = self.review_keepass_workloads_in(&tx, later, &later_request)?;
        if !comparison.matches_sources(&entries, &earlier, &later) {
            return Err(InvalidRecord);
        }
        tx.commit().map_err(|_| Corrupt)?;
        Ok(comparison)
    }

    pub fn export_keepass_source(
        &self,
        report: &RunId,
        scan_run: u32,
    ) -> Result<KeepassSource, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (inventory, run) = self.keepass_source_in(&tx, report)?;
        let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
        KeepassSource::new(scan_run, scan, inventory).ok_or(InvalidRecord)
    }

    fn keepass_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(KeepassSnapshot, RunId), StorageError> {
        let inventory = self.keepass_record(report)?.ok_or(InvalidRecord)?;
        let source = inventory.recorded_source().ok_or(InvalidRecord)?;
        let run = recorded_source_run(db, &source.capture, source.ordinals())?;
        Ok((inventory, run))
    }

    pub fn review_x509_workloads(
        &self,
        report: &RunId,
        references_through: Option<i64>,
        known_at: Option<&str>,
    ) -> Result<X509WorkloadReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.workload_watermark(references_through)?;
        let (proof, run) = self.x509_source_in(&tx, report)?;
        let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&run, through, &saved)?;
        X509WorkloadReview::new(proof, known_at, through, receipt).ok_or(InvalidRecord)
    }

    pub fn review_java_tls_certificates(
        &self,
        configuration: &RunId,
        inventory: &RunId,
    ) -> Result<X509Snapshot, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (lineage, configuration_scan) = self.format_lineage_source_in(&tx, configuration)?;
        let (inventory, inventory_scan) = self.x509_source_in(&tx, inventory)?;
        if configuration_scan != inventory_scan {
            return Err(InvalidRecord);
        }
        inventory
            .with_java_tls_lineage(&lineage)
            .ok_or(InvalidRecord)
    }

    pub fn review_systemd_certificates(
        &self,
        configuration: &RunId,
        request: &systemd::Request,
    ) -> Result<systemd::Review, StorageError> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        systemd::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
        .ok_or(InvalidRecord)
    }

    pub fn review_nginx_tls_certificates(
        &self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Result<nginx_tls::Review, StorageError> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
        .ok_or(InvalidRecord)
    }

    pub fn review_nginx_trust_bundle(
        &self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Result<nginx_tls::trust_bundle::Review, StorageError> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::trust_bundle::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
        .ok_or(InvalidRecord)
    }

    pub fn review_nginx_crls(
        &self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Result<nginx_tls::revocation::Review, StorageError> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::revocation::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
        .ok_or(InvalidRecord)
    }

    pub fn review_apache_crls(
        &self,
        configuration: &RunId,
        request: &TlsWorkloadRequest,
    ) -> Result<apache_crls::Review, StorageError> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        apache_crls::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
        .ok_or(InvalidRecord)
    }

    pub fn compare_nginx_tls_certificates(
        &self,
        request: nginx_tls::comparison::Request,
    ) -> Result<nginx_tls::comparison::Comparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.nginx_tls_comparison_in(&tx, &request)
            .map(|(comparison, _)| comparison)
    }

    pub(in crate::graph) fn nginx_tls_comparison_in(
        &self,
        db: &Connection,
        request: &nginx_tls::comparison::Request,
    ) -> Result<(nginx_tls::comparison::Comparison, [RunId; 2]), StorageError> {
        let certificates = self
            .x509_comparison_record(&request.certificates)?
            .ok_or(InvalidRecord)?;
        let review = |endpoint: &nginx_tls::comparison::EndpointRequest| {
            let inputs =
                self.tls_workload_inputs_in(db, &endpoint.configuration, &endpoint.review)?;
            let review = nginx_tls::Review::new(
                inputs.lineage,
                inputs.proof,
                &endpoint.review,
                inputs.through,
                inputs.receipt,
            )
            .ok_or(InvalidRecord)?;
            Ok::<_, StorageError>((review, inputs.scan))
        };
        let (earlier, left) = review(&request.earlier)?;
        let (later, right) = review(&request.later)?;
        if left == right {
            return Err(InvalidRecord);
        }
        let comparison = nginx_tls::comparison::Comparison::new(
            certificates,
            earlier,
            later,
            request.pairing.clone(),
        )
        .ok_or(InvalidRecord)?;
        Ok((comparison, [left, right]))
    }

    fn tls_workload_inputs(
        &self,
        configuration: &RunId,
        request: &TlsWorkloadRequest,
    ) -> Result<TlsWorkloadInputs, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.tls_workload_inputs_in(&tx, configuration, request)
    }

    fn tls_workload_inputs_in(
        &self,
        db: &Connection,
        configuration: &RunId,
        request: &TlsWorkloadRequest,
    ) -> Result<TlsWorkloadInputs, StorageError> {
        let through = self.workload_watermark(request.references_through)?;
        let certificate_report = request.certificate_report().ok_or(InvalidRecord)?;
        let (lineage, proof, scan) =
            self.tls_review_sources(db, configuration, &certificate_report)?;
        let saved = self.load_graph(&scan)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&scan, through, &saved)?;
        Ok(TlsWorkloadInputs {
            lineage,
            proof,
            scan,
            through,
            receipt,
        })
    }

    pub fn review_postgres_tls_certificates(
        &self,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Result<PostgresTlsReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.postgres_tls_review_in(&tx, configuration, certificate_report)
            .map(|(review, _)| review)
    }

    pub(in crate::graph) fn postgres_tls_review_in(
        &self,
        db: &Connection,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Result<(PostgresTlsReview, RunId), StorageError> {
        let (configuration, proof, scan) =
            self.tls_review_sources(db, configuration, certificate_report)?;
        let review = PostgresTlsReview::new(configuration, proof).ok_or(InvalidRecord)?;
        Ok((review, scan))
    }

    pub fn review_apache_tls_certificate(
        &self,
        configuration: &RunId,
        certificate_report: &RunId,
        declaration: u16,
    ) -> Result<ApacheTlsReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (configuration, proof, _) =
            self.tls_review_sources(&tx, configuration, certificate_report)?;
        ApacheTlsReview::new(configuration, proof, declaration).ok_or(InvalidRecord)
    }

    pub fn compare_apache_tls_certificates(
        &self,
        request: &apache_tls_comparison::Request,
    ) -> Result<apache_tls_comparison::Comparison, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.apache_tls_comparison_in(&tx, request)
            .map(|(comparison, _)| comparison)
    }

    pub(in crate::graph) fn apache_tls_comparison_in(
        &self,
        db: &Connection,
        request: &apache_tls_comparison::Request,
    ) -> Result<(apache_tls_comparison::Comparison, [RunId; 2]), StorageError> {
        let certificates = self
            .x509_comparison_record(&request.certificates)?
            .ok_or(InvalidRecord)?;
        let review = |endpoint: &apache_tls_comparison::Endpoint| {
            let (configuration, proof, scan) =
                self.tls_review_sources(db, &endpoint.configuration, &endpoint.proof)?;
            let review = ApacheTlsReview::new(configuration, proof, endpoint.declaration)
                .ok_or(InvalidRecord)?;
            Ok::<_, StorageError>((review, scan))
        };
        let (earlier, earlier_scan) = review(&request.earlier)?;
        let (later, later_scan) = review(&request.later)?;
        if earlier_scan == later_scan {
            return Err(InvalidRecord);
        }
        let comparison = apache_tls_comparison::Comparison::new(certificates, earlier, later)
            .ok_or(InvalidRecord)?;
        Ok((comparison, [earlier_scan, later_scan]))
    }

    fn tls_review_sources(
        &self,
        db: &Connection,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Result<(FormatLineage, X509Snapshot, RunId), StorageError> {
        let (configuration, configuration_scan) =
            self.format_lineage_source_in(db, configuration)?;
        let (proof, proof_scan) = self.x509_source_in(db, certificate_report)?;
        if configuration_scan != proof_scan {
            return Err(InvalidRecord);
        }
        Ok((configuration, proof, configuration_scan))
    }

    pub fn review_java_tls_workloads(
        &self,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<JavaReview, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.review_java_tls_workloads_in(&tx, report, request)
    }

    fn review_java_tls_workloads_in(
        &self,
        db: &Connection,
        report: &RunId,
        request: &ReviewRequest,
    ) -> Result<JavaReview, StorageError> {
        let through = self.workload_watermark(request.references_through)?;
        let (inventory, run) = self.x509_source_in(db, report)?;
        let saved = self.load_graph(&run)?.ok_or(Corrupt)?;
        let receipt = self.reference_receipt_at(&run, through, &saved)?;
        JavaReview::new(inventory, request, through, receipt).ok_or(InvalidRecord)
    }

    pub fn replay_java_tls_workload_comparison(
        &self,
        archive: &RunId,
        sources: &java_store::ReplayRequest,
    ) -> Result<JavaComparison, StorageError> {
        use java_store::Store;

        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let comparison = self
            .read_java_tls_workload_comparison(archive)?
            .ok_or(InvalidRecord)?;
        let certificates = self
            .x509_comparison_record(&sources.certificates)?
            .ok_or(InvalidRecord)?;
        let [earlier_request, later_request] = comparison.replay_requests().ok_or(Corrupt)?;
        let [earlier, later] = sources.inventories();
        let earlier = self.review_java_tls_workloads_in(&tx, earlier, &earlier_request)?;
        let later = self.review_java_tls_workloads_in(&tx, later, &later_request)?;
        if !comparison.matches_sources(&certificates, &earlier, &later) {
            return Err(InvalidRecord);
        }
        tx.commit().map_err(|_| Corrupt)?;
        Ok(comparison)
    }

    pub fn export_x509_source(
        &self,
        report: &RunId,
        scan_run: u32,
    ) -> Result<ProofSource, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let (proof, run) = self.x509_source_in(&tx, report)?;
        let scan = self.snapshot_record(&run)?.ok_or(Corrupt)?;
        ProofSource::new(scan_run, scan, proof).ok_or(InvalidRecord)
    }

    fn x509_source_in(
        &self,
        db: &Connection,
        report: &RunId,
    ) -> Result<(X509Snapshot, RunId), StorageError> {
        if !self.persistent || self.domain != DOMAIN {
            return Err(InvalidRecord);
        }
        let proof = self.x509_record(report)?.ok_or(InvalidRecord)?;
        let sources = proof.recorded_sources().ok_or(InvalidRecord)?;
        let ordinals = proof.recorded_file_ordinals().chain(
            proof
                .java_tls_stores()
                .into_iter()
                .flat_map(|stores| stores.selected_ordinals()),
        );
        let run = recorded_source_run(db, &sources.capture, ordinals)?;
        Ok((proof, run))
    }

    pub fn review_occurrence_formats(
        &self,
        run: &RunId,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
    ) -> Result<Page, StorageError> {
        self.review_occurrence_request(
            run,
            OccurrenceReviewRequest {
                through,
                after,
                filter,
                ..Default::default()
            },
        )
    }

    /// Count saved evidence or read gaps across ordered captures at one cutoff.
    pub fn count_capture_evidence(
        &self,
        runs: &[RunId],
        through: Option<i64>,
        filter: Filter,
        cancelled: impl Fn() -> bool,
    ) -> Result<(i64, Vec<CaptureEvidenceCounts>), StorageError> {
        if !filter.valid() || !(filter.is_evidence() || filter.read_gap().is_some()) {
            return Err(InvalidRecord);
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(through)?;
        let allows_prefix = version(&tx)? >= OCCURRENCE_HEADER_VERSION;
        let gap = filter.read_gap();
        let profile = filter.profile();
        let mut stmt = tx
            .prepare(&capture_observations(&tx)?)
            .map_err(|_| Corrupt)?;
        let mut results = Vec::with_capacity(runs.len());
        for run in runs {
            if cancelled() {
                return Err(Unavailable);
            }
            let (capture, _) = capture(&tx, run)?;
            let mut rows = stmt
                .query(params![run.as_str(), through])
                .map_err(|_| Corrupt)?;
            let mut counts = CaptureEvidenceCounts {
                profile_reads: profile.map(|_| CaptureReadCoverage::default()),
                ..Default::default()
            };
            let mut ordinal = 0;
            while let Some(row) = rows.next().map_err(|_| Corrupt)? {
                if cancelled() {
                    return Err(Unavailable);
                }
                if row.get::<_, u32>(0).map_err(|_| Corrupt)? != ordinal
                    || ordinal >= capture.candidates
                {
                    return Err(Corrupt);
                }
                ordinal += 1;
                let matches_profile = if let Some(selected) = profile {
                    let name: String = row.get(1).map_err(|_| Corrupt)?;
                    let recorded = Profile::parse(&name)
                        .filter(|profile| profile.available_in(capture.profile_registry_version))
                        .ok_or(Corrupt)?;
                    recorded == selected
                } else {
                    true
                };
                let observation = observation_at(
                    &tx,
                    &capture,
                    row,
                    through,
                    allows_prefix,
                    gap.is_none() && matches_profile,
                )?;
                let prefix = match &observation {
                    Some(observation) => observation.read_gap() == Some(ReadGap::PrefixOnly),
                    None => super::observed_prefix(
                        row.get(3).map_err(|_| Corrupt)?,
                        row.get(6).map_err(|_| Corrupt)?,
                        allows_prefix,
                    )?,
                };
                counts.reads.record(observation.as_ref(), prefix);
                if let Some(reads) = counts.profile_reads.as_mut().filter(|_| matches_profile) {
                    reads.record(observation.as_ref(), prefix);
                }
                if matches_profile
                    && gap.is_none()
                    && observation
                        .as_ref()
                        .is_some_and(|sample| filter.includes(sample))
                {
                    counts.matching_occurrences += 1;
                    counts.matching_prefixes += usize::from(prefix);
                }
            }
            if ordinal != capture.candidates {
                return Err(Corrupt);
            }
            if let Some(gap) = gap {
                let reads = counts.profile_reads.unwrap_or(counts.reads);
                counts.matching_occurrences = gap
                    .matching_count(reads.coverage, reads.prefix_observed)
                    .ok_or(Corrupt)?;
                if matches!(gap, ReadGap::Any | ReadGap::PrefixOnly) {
                    counts.matching_prefixes = reads.prefix_observed as usize;
                }
            }
            results.push(counts);
        }
        Ok((through, results))
    }

    pub fn assess_occurrence_formats(
        &self,
        run: &RunId,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
        label: FormatEvidence,
    ) -> Result<Page, StorageError> {
        self.review_occurrence_request(
            run,
            OccurrenceReviewRequest {
                through,
                after,
                filter,
                assess: Some(label),
                ..Default::default()
            },
        )
    }

    pub fn review_occurrence_formats_with_references(
        &self,
        run: &RunId,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
        label: Option<FormatEvidence>,
        references_through: Option<i64>,
    ) -> Result<Page, StorageError> {
        self.review_occurrence_request(
            run,
            OccurrenceReviewRequest {
                through,
                after,
                filter,
                assess: label,
                with_references: true,
                references_through,
                ..Default::default()
            },
        )
    }

    pub fn survey_occurrence_formats(
        &self,
        run: &RunId,
        through: Option<i64>,
        after: Option<u32>,
        filter: Filter,
        references: WorkloadReferences,
    ) -> Result<Page, StorageError> {
        let (with_references, references_through) = match references {
            WorkloadReferences::Omit => (false, None),
            WorkloadReferences::Through(cutoff) => (true, cutoff),
        };
        self.review_occurrence_request(
            run,
            OccurrenceReviewRequest {
                through,
                after,
                filter,
                assess_all: true,
                with_references,
                references_through,
                ..Default::default()
            },
        )
    }

    /// Assess disjoint pages of recorded captures at one observation cutoff.
    pub fn survey_capture_pages(
        &self,
        pages: &[Vec<RunId>],
        through: i64,
        profile: Option<Profile>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<CredentialSurvey>, StorageError> {
        if !(1..=MAX_PLAN_STREAM_PAGES).contains(&pages.len()) {
            return Err(InvalidRecord);
        }
        let mut runs = BTreeSet::new();
        for page in pages {
            if page.len() > MAX_PLAN_PARTITIONS
                || page.iter().any(|run| !runs.insert(run.as_str()))
                || runs.len() > MAX_PLAN_STREAM_PARTITIONS
            {
                return Err(InvalidRecord);
            }
        }
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let through = self.occurrence_format_watermark(Some(through))?;
        let request = OccurrenceReviewRequest {
            through: Some(through),
            assess_all: true,
            filter: profile.map_or(Filter::All, |profile| Filter::All.with_profile(profile)),
            ..Default::default()
        };
        pages
            .iter()
            .map(|scans| {
                let mut survey = CredentialSurvey::new(profile.is_some());
                for scan in scans {
                    if cancelled() {
                        return Err(Unavailable);
                    }
                    let page = self.review_occurrence_transaction(&tx, scan, request)?;
                    survey = survey
                        .combined(page.credential_survey().ok_or(Corrupt)?)
                        .ok_or(Corrupt)?;
                }
                Ok(survey)
            })
            .collect()
    }

    pub fn review_occurrence_request(
        &self,
        run: &RunId,
        request: OccurrenceReviewRequest,
    ) -> Result<Page, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        self.review_occurrence_transaction(&tx, run, request)
    }

    pub(super) fn review_occurrence_transaction(
        &self,
        tx: &rusqlite::Transaction<'_>,
        run: &RunId,
        request: OccurrenceReviewRequest,
    ) -> Result<Page, StorageError> {
        if !request.valid() || (self.domain != DOMAIN && request.with_references) {
            return Err(InvalidRecord);
        }
        let OccurrenceReviewRequest {
            through,
            after,
            filter,
            ..
        } = request;
        let mut assessment = match request.assess {
            Some(label) => Some(Assessment::Rule(
                CaptureAssessment::new(label).ok_or(InvalidRecord)?,
            )),
            None if request.assess_all => Some(Assessment::Survey(CredentialSurvey::new(
                filter.profile().is_some(),
            ))),
            None => None,
        };
        let through = self.occurrence_format_watermark(through)?;
        let references_through = request
            .with_references
            .then(|| self.workload_watermark(request.references_through))
            .transpose()?;
        let (capture, expected_unprofiled) = capture_in_domain(tx, run, &self.domain)?;
        let allows_prefix = version(tx)? >= OCCURRENCE_HEADER_VERSION;
        if after.is_some_and(|after| after >= capture.candidates) {
            return Err(InvalidRecord);
        }
        let mut stmt = tx
            .prepare(&capture_observations(tx)?)
            .map_err(|_| Corrupt)?;
        let mut rows = stmt
            .query(params![run.as_str(), through])
            .map_err(|_| Corrupt)?;
        let mut coverage = Coverage::default();
        let mut profile_coverage = filter.profile().map(|_| Coverage::default());
        let mut selected_prefixes = filter.read_gap().map(|_| 0u32);
        let mut evidence_matches = request.count_matches.then(EvidenceMatches::default);
        let mut items = Vec::new();
        let mut seen = 0;
        let mut unprofiled = 0;
        while let Some(row) = rows.next().map_err(|_| Corrupt)? {
            let ordinal: u32 = row.get(0).map_err(|_| Corrupt)?;
            let profile: String = row.get(1).map_err(|_| Corrupt)?;
            let profile = Profile::parse(&profile)
                .filter(|profile| profile.available_in(capture.profile_registry_version))
                .ok_or(Corrupt)?;
            if ordinal != seen || seen >= capture.candidates {
                return Err(Corrupt);
            }
            seen += 1;
            unprofiled += u64::from(profile == Profile::UnprofiledFile);
            let matches_profile = filter.matches_profile(profile);
            let profile_counts = profile_coverage.as_mut().filter(|_| matches_profile);
            let prefix_only =
                if let Some(prefixes) = selected_prefixes.as_mut().filter(|_| matches_profile) {
                    let sequence: Option<i64> = row.get(4).map_err(|_| Corrupt)?;
                    let prefix_only = sequence.is_some()
                        && super::observed_prefix(
                            row.get(3).map_err(|_| Corrupt)?,
                            row.get(6).map_err(|_| Corrupt)?,
                            allows_prefix,
                        )?;
                    *prefixes += u32::from(prefix_only);
                    prefix_only
                } else {
                    false
                };
            let in_window = matches_profile
                && after.is_none_or(|after| ordinal > after)
                && items.len() <= PAGE_SIZE;
            let count_match = matches_profile && evidence_matches.is_some();
            let Some(observation) = observation_at(
                tx,
                &capture,
                row,
                through,
                allows_prefix,
                assessment.is_some()
                    || count_match
                    || (in_window && filter.needs_observed_sample(prefix_only)),
            )?
            else {
                coverage.observed += 1;
                if let Some(counts) = profile_counts {
                    counts.observed += 1;
                }
                continue;
            };
            coverage.record(&observation);
            if let Some(counts) = profile_counts {
                counts.record(&observation);
            }
            if let Some(assessment) = &mut assessment {
                assessment
                    .record(&observation, matches_profile)
                    .ok_or(Corrupt)?;
            }
            if (in_window || count_match) && filter.includes(&observation) {
                if let Some(matches) = &mut evidence_matches {
                    matches.record(ordinal, after, &observation);
                }
                if in_window {
                    items.push(Entry {
                        position: Position { ordinal, profile },
                        observation,
                    });
                }
            }
        }
        if seen != capture.candidates || unprofiled != expected_unprofiled {
            return Err(Corrupt);
        }
        let next_after = if items.len() > PAGE_SIZE {
            items.pop();
            items.last().map(|entry| entry.position.ordinal)
        } else {
            None
        };
        let page = Page::new_with_read_coverage(
            capture,
            coverage,
            Window {
                through,
                after,
                next_after,
                filter,
            },
            items,
            profile_coverage,
            selected_prefixes,
        )
        .ok_or(Corrupt)?;
        let page = match evidence_matches {
            Some(matches) => page.with_evidence_matches(matches).ok_or(Corrupt)?,
            None => page,
        };
        let page = match assessment {
            Some(assessment) => assessment.attach(page).ok_or(Corrupt),
            None => Ok(page),
        }?;
        if self.domain != DOMAIN {
            page.with_local_catalog().ok_or(Corrupt)
        } else if let Some(through) = references_through {
            let saved = self.load_graph(run)?.ok_or(Corrupt)?;
            let receipt = self.reference_receipt_at(run, through, &saved)?;
            page.with_workload_references(through, receipt)
                .ok_or(Corrupt)
        } else {
            Ok(page)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::{
        file_objects::{FileObject, FileObjectCapture},
        formats::{
            credential_coverage::UnassessedReason, Format, FormatSnapshot, MAX_FORMAT_INPUT_BYTES,
        },
        graph::ValidationMode,
        path_hex, Candidate, CandidateKind, Evidence, ScanReport,
    };
    use serde_json::json;

    fn catalog() -> SqliteGraphCatalog {
        let mut catalog = SqliteGraphCatalog::in_memory(DOMAIN, ValidationMode::Catalog).unwrap();
        catalog.bind_test_domain();
        catalog
            .connection
            .execute_batch(concat!(
                include_str!("../../../../../../../../migrations/sqlite/0004_history.sql"),
                "INSERT INTO local_identity VALUES (1,randomblob(32)); PRAGMA user_version=2;"
            ))
            .unwrap();
        let migration = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();
        catalog.persistent = true;
        catalog
    }

    #[test]
    fn kubernetes_archives_revalidate_bound_scans_after_migration() {
        use ds_domain::{
            formats::lineage::RecordedFormatSources,
            kubernetes::{
                comparison::{Comparison, Store as _},
                Id, ObjectSources, Secret, Snapshot, Store as _,
            },
        };
        let run = |name| RunId::parse(name).unwrap();
        let first = run("before");
        let last = run("after");
        let archive = run("review");
        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let mut catalog = catalog();
        let scan = ScanReport {
            visited: 1,
            regular_file_visits: 1,
            unmatched_regular_file_visits: 1,
            candidates: vec![Candidate {
                path_hex: path_hex(b"/synthetic/manifest"),
                kind: CandidateKind::UnprofiledFile,
                profile_id: "unprofiled-file".into(),
                evidence: Evidence::MetadataOnly,
                size_bytes: 64,
            }],
            ..ScanReport::default()
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: vec![Some(FileObject {
                mount: 10,
                device: 12,
                inode: 3,
                born_seconds: 1_700_000_000,
                born_nanos: 0,
                modified: Some((1_700_000_000, 0)),
                changed: Some((1_700_000_000, 0)),
            })],
        };
        for (run, at) in [(&first, earlier_at), (&last, later_at)] {
            let graph = ds_discovery::projection::snapshot(&scan, DOMAIN, at, at).unwrap();
            catalog
                .record_scan_with_file_objects(
                    run,
                    &graph,
                    &scan,
                    &["/synthetic".into()],
                    true,
                    Some(&objects),
                )
                .unwrap();
        }
        let snapshot = |run, at| {
            let id = Id::new(1).unwrap();
            Snapshot::new(
                at,
                0,
                vec![Secret {
                    scope: id,
                    name: id,
                    keys: 1,
                }],
                vec![],
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: capture(&catalog.connection, run).unwrap().0,
                ordinals: vec![0],
            })
            .unwrap()
            .with_object_sources(ObjectSources {
                secrets: vec![0],
                workloads: vec![],
            })
            .unwrap()
        };
        let earlier = snapshot(&first, earlier_at);
        let comparison = Comparison::new(
            "2026-03-03T00:00:00Z",
            snapshot(&first, earlier_at),
            snapshot(&last, later_at),
            vec![],
            vec![],
        )
        .unwrap();
        catalog
            .connection
            .execute_batch(
                "DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings;
             DROP TABLE kubernetes_source_bindings; PRAGMA user_version=48",
            )
            .unwrap();
        catalog.put_kubernetes(&archive, &earlier).unwrap();
        catalog
            .put_kubernetes_comparison(&archive, &comparison)
            .unwrap();
        assert_eq!(
            catalog.read_kubernetes(&archive).unwrap().as_ref(),
            Some(&earlier)
        );
        assert_eq!(
            catalog.bind_kubernetes_source(&archive, &first),
            Err(InvalidRecord)
        );
        let tx = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&tx).unwrap();
        tx.commit().unwrap();
        catalog.bind_kubernetes_source(&archive, &first).unwrap();
        catalog
            .bind_kubernetes_comparison_source(&archive, [&first, &last])
            .unwrap();
        assert_eq!(
            catalog
                .read_kubernetes_comparison(&archive)
                .unwrap()
                .as_ref(),
            Some(&comparison)
        );
        catalog.verify().unwrap();
        for statement in [
            "INSERT OR REPLACE INTO kubernetes_source_bindings SELECT * FROM kubernetes_source_bindings",
            "UPDATE kubernetes_source_bindings SET scan_id='after'",
            "DELETE FROM kubernetes_comparison_source_bindings",
        ] {
            assert!(catalog.connection.execute(statement, []).is_err());
        }
        catalog
            .connection
            .execute_batch(
                "DROP TRIGGER kubernetes_comparison_source_binding_no_update;
             UPDATE kubernetes_comparison_source_bindings
             SET earlier_scan_id='after',later_scan_id='before';",
            )
            .unwrap();
        assert_eq!(catalog.read_kubernetes_comparison(&archive), Err(Corrupt));
        assert_eq!(catalog.list_kubernetes_comparisons(None), Err(Corrupt));
        assert_eq!(catalog.verify(), Err(Corrupt));
        catalog
            .connection
            .execute_batch(
                "DROP TRIGGER kubernetes_source_binding_no_update;
             UPDATE kubernetes_source_bindings SET scan_id='after';",
            )
            .unwrap();
        assert_eq!(catalog.read_kubernetes(&archive), Err(Corrupt));
        assert_eq!(catalog.list_kubernetes(None), Err(Corrupt));
        assert_eq!(catalog.verify(), Err(Corrupt));
    }

    #[test]
    fn x509_request_archive_migrates_and_revalidates_both_recorded_roles() {
        use ds_domain::{
            graph::timestamp,
            x509::{
                request::{Comparison, RecordedSources},
                Algorithm,
            },
        };

        let run = |name| RunId::parse(name).unwrap();
        let scan = run("request-scan");
        let archive = run("request-comparison");
        let at = "2026-03-01T00:00:00Z";
        let observed_at = timestamp(at).unwrap().timestamp();
        let mut catalog = catalog();
        let scan_report = ScanReport {
            visited: 3,
            regular_file_visits: 3,
            unmatched_regular_file_visits: 3,
            candidates: ["/synthetic/00", "/synthetic/01", "/synthetic/02"]
                .map(|path| Candidate {
                    path_hex: path_hex(path.as_bytes()),
                    kind: CandidateKind::UnprofiledFile,
                    profile_id: "unprofiled-file".into(),
                    evidence: Evidence::MetadataOnly,
                    size_bytes: 64,
                })
                .into(),
            ..ScanReport::default()
        };
        let graph = ds_discovery::projection::snapshot(&scan_report, DOMAIN, at, at).unwrap();
        let object = |inode| {
            Some(FileObject {
                mount: 10,
                device: 12,
                inode,
                born_seconds: 1_700_000_000,
                born_nanos: 0,
                modified: Some((1_700_000_000, 0)),
                changed: Some((1_700_000_000, 0)),
            })
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: vec![object(1), None, object(2)],
        };
        catalog
            .record_scan_with_file_objects(
                &scan,
                &graph,
                &scan_report,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let capture = capture(&catalog.connection, &scan).unwrap().0;
        let observed =
            |matches| Comparison::new(observed_at, Algorithm::Ec, Algorithm::Ec, matches).unwrap();
        let recorded = |request_ordinal, certificate_ordinal, matches| {
            observed(matches)
                .with_recorded_sources(RecordedSources {
                    capture: capture.clone(),
                    request_ordinal,
                    certificate_ordinal,
                })
                .unwrap()
        };
        let original = recorded(2, 0, true);
        catalog
            .connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; PRAGMA user_version=45")
            .unwrap();
        assert_eq!(catalog.read_x509_request_comparison(&archive), Ok(None));
        assert_eq!(
            catalog.put_x509_request_comparison(&archive, &scan, &original),
            Err(InvalidRecord)
        );
        let upgrade = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&upgrade).unwrap();
        upgrade.commit().unwrap();

        for invalid in [observed(true), recorded(2, 1, true)] {
            assert_eq!(
                catalog.put_x509_request_comparison(&archive, &scan, &invalid),
                Err(InvalidRecord)
            );
        }
        assert_eq!(
            catalog.put_x509_request_comparison(&archive, &run("different-scan"), &original),
            Err(InvalidRecord)
        );
        for _ in 0..2 {
            catalog
                .put_x509_request_comparison(&archive, &scan, &original)
                .unwrap();
        }
        assert_eq!(
            catalog
                .read_x509_request_comparison(&archive)
                .unwrap()
                .unwrap(),
            original
        );
        assert_eq!(
            catalog.put_x509_request_comparison(&archive, &scan, &recorded(2, 0, false)),
            Err(StorageError::Conflict)
        );
        let source = catalog
            .export_x509_request_comparison_source(&archive, 71)
            .unwrap();
        assert_eq!(source.scan_run(), 71);
        assert_eq!(source.comparison(), &original);
        assert_eq!(
            Some(source.scan().clone()),
            catalog.snapshot_record(&scan).unwrap()
        );
        assert_eq!(
            catalog.export_x509_request_comparison_source(&archive, 0),
            Err(InvalidRecord)
        );
        catalog.verify().unwrap();

        let update = "UPDATE x509_request_comparisons SET snapshot=?1 WHERE run_id=?2";
        let swapped = recorded(0, 2, true).encode().unwrap();
        assert!(catalog
            .connection
            .execute(update, params![&swapped, archive.as_str()])
            .is_err());
        assert!(catalog
            .connection
            .execute("DELETE FROM x509_request_comparisons", [])
            .is_err());
        assert!(catalog
            .connection
            .execute(
                "INSERT INTO x509_request_comparisons VALUES('untracked',?1,2,1,?2)",
                params![scan.as_str(), &swapped],
            )
            .is_err());
        catalog
            .connection
            .execute_batch("DROP TRIGGER x509_request_comparison_no_update")
            .unwrap();
        catalog
            .connection
            .execute(update, params![swapped, archive.as_str()])
            .unwrap();
        assert_eq!(catalog.read_x509_request_comparison(&archive), Err(Corrupt));
        assert_eq!(
            catalog.export_x509_request_comparison_source(&archive, 71),
            Err(Corrupt)
        );
        assert_eq!(catalog.verify(), Err(Corrupt));
    }

    #[test]
    fn tls_comparison_archives_replay_both_bound_captures() {
        use ds_domain::{
            formats::{
                lineage::{
                    apache_auth_files::Scope,
                    apache_tls_files::{ApacheTlsFiles, Declaration, Role},
                    nginx_tls_files::{self, NginxTlsFiles},
                    FileReference, RecordedFormatSources, Store as _,
                },
                CredentialValueKind, FormatStore,
            },
            scan_lineage::{capture::Writer as _, ScanLineage},
            x509::{
                comparison::Store as _, instant, CertificateFile, RecordedCertificateSources,
                X509Store,
            },
        };
        let run = |name| RunId::parse(name).unwrap();
        let archive = run("archived-apache-comparison");
        let mut catalog = catalog();
        catalog
            .connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; PRAGMA user_version=44")
            .unwrap();
        assert_eq!(
            catalog.read_apache_tls_certificate_comparison(&archive),
            Ok(None)
        );
        let migration = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&migration).unwrap();
        migration.commit().unwrap();

        let pair = ds_domain::x509::comparison::Comparison::decode(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/x509-comparison-v1.json"
        )))
        .unwrap();
        let scans = [run("initial"), run("renewed")];
        let configs = [run("initial-apache"), run("renewed-apache")];
        let nginx = [run("initial-nginx"), run("renewed-nginx")];
        let proofs = [run("initial-server"), run("renewed-server")];
        let scan = ScanReport {
            visited: 3,
            regular_file_visits: 3,
            unmatched_regular_file_visits: 3,
            candidates: ["/synthetic/00", "/synthetic/01", "/synthetic/02"]
                .map(|path| Candidate {
                    path_hex: path_hex(path.as_bytes()),
                    kind: CandidateKind::UnprofiledFile,
                    profile_id: "unprofiled-file".into(),
                    evidence: Evidence::MetadataOnly,
                    size_bytes: 64,
                })
                .into(),
            ..ScanReport::default()
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: (1..=3)
                .map(|inode| {
                    Some(FileObject {
                        mount: 10,
                        device: 12,
                        inode,
                        born_seconds: 1_700_000_000,
                        born_nanos: 0,
                        modified: Some((1_700_000_000, 0)),
                        changed: Some((1_700_000_000, 0)),
                    })
                })
                .collect(),
        };
        let mut all_sources = Vec::new();
        let positions = [
            ([1, 2], vec![1, 2], vec![0, 1]),
            ([2, 1], vec![1, 2, 3], vec![1, 0]),
        ];
        for (index, (snapshot, ([first_file, second_file], others, path))) in
            pair.captures().into_iter().zip(positions).enumerate()
        {
            let completed = instant(snapshot.observed_at() - 60).unwrap();
            let at = instant(snapshot.observed_at()).unwrap();
            let scan_id = &scans[index];
            let graph =
                ds_discovery::projection::snapshot(&scan, DOMAIN, &completed, &completed).unwrap();
            catalog
                .record_scan_with_file_objects(
                    scan_id,
                    &graph,
                    &scan,
                    &["/synthetic".into()],
                    true,
                    Some(&objects),
                )
                .unwrap();
            let recorded = capture(&catalog.connection, scan_id).unwrap().0;
            let source = RecordedCertificateSources {
                bundle_page: None,
                capture: recorded.clone(),
                files: vec![
                    CertificateFile {
                        ordinal: first_file,
                        certificates: vec![0],
                    },
                    CertificateFile {
                        ordinal: second_file,
                        certificates: others,
                    },
                ],
            };
            let proof = X509Snapshot::decode(&snapshot.encode().unwrap())
                .unwrap()
                .with_verified_path(path, false)
                .unwrap()
                .with_recorded_sources(source.clone())
                .unwrap();
            catalog.put_x509(&proofs[index], &proof).unwrap();
            all_sources.push(source);

            let configuration = FormatLineage::from_apache_tls_files(
                FormatSnapshot::with_credential_values(
                    &at,
                    vec![
                        (
                            Format::ApacheTlsConfig,
                            CredentialValueKind::Reference.into(),
                        ),
                        (Format::CertificateDer, Default::default()),
                    ],
                    None,
                )
                .unwrap(),
                ApacheTlsFiles {
                    has_includes: false,
                    declarations: [Scope::VirtualHost, Scope::Global]
                        .into_iter()
                        .map(|scope| Declaration {
                            scope,
                            role: Role::Certificate,
                            file: FileReference::Selected { occurrence: 1 },
                        })
                        .collect(),
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: recorded.clone(),
                ordinals: vec![0, 1],
            })
            .unwrap();
            let configuration_id = &configs[index];
            catalog
                .put_format(configuration_id, configuration.format())
                .unwrap();
            catalog
                .put_format_lineage(configuration_id, &configuration)
                .unwrap();
            let format = FormatSnapshot::with_credential_values(
                &at,
                vec![
                    (
                        Format::NginxTlsConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::CertificateDer, Default::default()),
                ],
                None,
            )
            .unwrap();
            let nginx_lineage = FormatLineage::from_nginx_tls_files(
                format,
                NginxTlsFiles {
                    has_includes: false,
                    declarations: [2, 4]
                        .map(|block| nginx_tls_files::Declaration {
                            scope: nginx_tls_files::Scope::Server,
                            role: nginx_tls_files::Role::Certificate,
                            block: Some(block + index as u16 * 4),
                            file: FileReference::Selected { occurrence: 1 },
                        })
                        .into(),
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: recorded,
                ordinals: vec![0, 1],
            })
            .unwrap();
            catalog
                .put_format(&nginx[index], nginx_lineage.format())
                .unwrap();
            catalog
                .put_format_lineage(&nginx[index], &nginx_lineage)
                .unwrap();
            let ns = (snapshot.observed_at() - 60) * 1_000_000_000;
            let refs = serde_json::to_vec(&json!([
                {"workload":11 + index,"occurrence":index,"observed_ns":ns,"valid_from_ns":ns}
            ]))
            .unwrap();
            let receipt = ScanLineage::from_reference_bytes(
                catalog.snapshot_record(scan_id).unwrap().unwrap(),
                &refs,
            )
            .unwrap();
            assert_eq!(
                catalog.put_lineage_with_receipt(scan_id, &receipt).unwrap(),
                index as i64 + 1
            );
        }
        let pair = pair
            .with_recorded_sources(all_sources.try_into().unwrap())
            .unwrap();
        catalog.put_x509_comparison(&run("pair"), &pair).unwrap();
        let nginx_request = |cutoffs: Option<[i64; 2]>| {
            let mut request = json!({
                "schema_version":1,"certificates":"pair",
                "earlier":{"configuration":"initial-nginx","review":{"schema_version":1,"certificate_report":"initial-server"}},
                "later":{"configuration":"renewed-nginx","review":{"schema_version":1,"certificate_report":"renewed-server"}},
                "pairing":{"earlier":2,"later":1,"alignment":{"workloads":[{"earlier":11,"later":12}]}}
            });
            if let Some([earlier, later]) = cutoffs {
                request["earlier"]["review"]["references_through"] = json!(earlier);
                request["later"]["review"]["references_through"] = json!(later);
            }
            nginx_tls::comparison::Request::decode(&serde_json::to_vec(&request).unwrap()).unwrap()
        };
        assert_eq!(
            catalog.compare_nginx_tls_certificates(nginx_request(Some([1, 1]))),
            Err(InvalidRecord)
        );
        let compared = catalog
            .compare_nginx_tls_certificates(nginx_request(Some([1, 2])))
            .unwrap();
        let compared =
            nginx_tls::comparison::Comparison::decode(&compared.encode().unwrap()).unwrap();
        let report = compared.report().unwrap();
        assert!(matches!(
            report.leaf_match,
            nginx_tls::comparison::LeafMatch::SamePublicKey
        ));
        assert_eq!((report.earlier.block, report.later.block), (4, 6));
        assert!(report.aligned_workloads[0].earlier.configuration);
        assert!(report.aligned_workloads[0].later.certificate_file);

        let nginx_archive = run("archived-nginx-comparison");
        assert_eq!(
            catalog.read_nginx_tls_certificate_comparison(&nginx_archive),
            Ok(None)
        );
        let expected_nginx = catalog
            .compare_nginx_tls_certificates(nginx_request(None))
            .unwrap();
        catalog
            .put_nginx_tls_certificate_comparison(&nginx_archive, nginx_request(None))
            .unwrap();
        let newer = run("subsequent");
        let at = "2026-03-05T00:00:00Z";
        let graph = ds_discovery::projection::snapshot(&scan, DOMAIN, at, at).unwrap();
        catalog
            .record_scan_with_file_objects(
                &newer,
                &graph,
                &scan,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let newer_snapshot = catalog.snapshot_record(&newer).unwrap().unwrap();
        let observed_ns = newer_snapshot.completed_ns();
        let references = serde_json::to_vec(&json!([
            {"workload":13,"occurrence":0,"observed_ns":observed_ns,"valid_from_ns":observed_ns}
        ]))
        .unwrap();
        let receipt = ScanLineage::from_reference_bytes(newer_snapshot, &references).unwrap();
        assert_eq!(
            catalog.put_lineage_with_receipt(&newer, &receipt).unwrap(),
            3
        );
        let unpinned = catalog
            .compare_nginx_tls_certificates(nginx_request(None))
            .unwrap();
        assert_eq!(unpinned.report().unwrap().later.references_through, 3);
        assert_eq!(expected_nginx.report().unwrap().later.references_through, 2);
        for request in [nginx_request(None), nginx_request(Some([2, 2]))] {
            catalog
                .put_nginx_tls_certificate_comparison(&nginx_archive, request)
                .unwrap();
        }
        assert_eq!(
            catalog
                .put_nginx_tls_certificate_comparison(&nginx_archive, nginx_request(Some([2, 3]))),
            Err(StorageError::Conflict)
        );
        assert_eq!(
            catalog.read_nginx_tls_certificate_comparison(&nginx_archive),
            Ok(Some(expected_nginx))
        );
        catalog.verify().unwrap();
        let original: Vec<u8> = catalog
            .connection
            .query_row(
                "SELECT snapshot FROM nginx_tls_certificate_comparisons WHERE run_id=?1",
                params![nginx_archive.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let original = String::from_utf8(original).unwrap();
        let wrong_scans = original.replacen(
            r#""scans":["initial","renewed"]"#,
            r#""scans":["renewed","initial"]"#,
            1,
        );
        assert_ne!(wrong_scans, original);
        assert!(
            nginx_tls::comparison::storage::Stored::decode_stored(wrong_scans.as_bytes()).is_some()
        );
        let update = "UPDATE nginx_tls_certificate_comparisons SET snapshot=?1 WHERE run_id=?2";
        let params = params![wrong_scans.as_bytes(), nginx_archive.as_str()];
        assert!(catalog.connection.execute(update, params).is_err());
        let trigger: String = catalog
            .connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name='nginx_tls_certificate_comparison_no_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        catalog
            .connection
            .execute_batch("DROP TRIGGER nginx_tls_certificate_comparison_no_update")
            .unwrap();
        catalog.connection.execute(update, params).unwrap();
        assert_eq!(
            catalog.read_nginx_tls_certificate_comparison(&nginx_archive),
            Err(Corrupt)
        );
        assert_eq!(catalog.verify(), Err(Corrupt));
        catalog
            .connection
            .execute(update, params![original.as_bytes(), nginx_archive.as_str()])
            .unwrap();
        catalog.connection.execute_batch(&trigger).unwrap();

        let request = |declaration| {
            apache_tls_comparison::Request::decode(&serde_json::to_vec(&json!({
            "schema_version":1,
            "certificates":"pair",
            "earlier":{"configuration":"initial-apache","proof":"initial-server","declaration":1},
            "later":{"configuration":"renewed-apache","proof":"renewed-server","declaration":declaration}
        })).unwrap()).unwrap()
        };
        let expected = catalog
            .compare_apache_tls_certificates(&request(2))
            .unwrap();
        assert!(matches!(
            expected.report().unwrap().leaf_match,
            apache_tls_comparison::LeafMatch::SamePublicKey
        ));
        for _ in 0..2 {
            catalog
                .put_apache_tls_certificate_comparison(&archive, request(2))
                .unwrap();
        }
        assert_eq!(
            catalog.put_apache_tls_certificate_comparison(&archive, request(1)),
            Err(StorageError::Conflict)
        );
        assert_eq!(
            catalog.read_apache_tls_certificate_comparison(&archive),
            Ok(Some(expected))
        );
        catalog.verify().unwrap();

        let bytes: Vec<u8> = catalog
            .connection
            .query_row(
                "SELECT snapshot FROM apache_tls_certificate_comparisons WHERE run_id=?1",
                params![archive.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let original = String::from_utf8(bytes).unwrap();
        let wrong_scans = original.replacen(
            r#""scans":["initial","renewed"]"#,
            r#""scans":["renewed","initial"]"#,
            1,
        );
        assert_ne!(wrong_scans, original);
        assert!(
            apache_tls_comparison::storage::Stored::decode_stored(wrong_scans.as_bytes()).is_some()
        );
        let update = "UPDATE apache_tls_certificate_comparisons SET snapshot=?1 WHERE run_id=?2";
        assert!(catalog
            .connection
            .execute(update, params![wrong_scans.as_bytes(), archive.as_str()])
            .is_err());
        catalog
            .connection
            .execute_batch("DROP TRIGGER apache_tls_certificate_comparison_no_update")
            .unwrap();
        catalog
            .connection
            .execute(update, params![wrong_scans.as_bytes(), archive.as_str()])
            .unwrap();
        assert_eq!(
            catalog.read_apache_tls_certificate_comparison(&archive),
            Err(Corrupt)
        );
        assert_eq!(catalog.verify(), Err(Corrupt));
    }

    #[test]
    fn file_lineage_reviews_replay_workloads_at_exact_tracked_ordinals() {
        use ds_domain::formats::{
            lineage::{
                ansible_vault_files::{self, AnsibleVaultFiles, Origin},
                apache_auth_files::{ApacheAuthFiles, Declaration, Scope},
                git_credential_files::{self, GitCredentialFiles, Helper},
                nginx_tls_files::{self, NginxTlsFiles},
                FileReference, RecordedFormatSources, Store as _,
            },
            CredentialValueKind, FormatStore,
        };
        let run = RunId::parse("apache-scan").unwrap();
        let report_id = RunId::parse("apache-report").unwrap();
        let untracked_id = RunId::parse("apache-untracked").unwrap();
        let at = "2026-03-01T00:00:00Z";
        let mut catalog = catalog();
        let scan = ScanReport {
            visited: 4,
            regular_file_visits: 4,
            unmatched_regular_file_visits: 4,
            candidates: [
                "/synthetic/auth-db",
                "/synthetic/request-conf",
                "/synthetic/untracked",
                "/synthetic/vault",
            ]
            .into_iter()
            .map(|path| Candidate {
                path_hex: path_hex(path.as_bytes()),
                kind: CandidateKind::UnprofiledFile,
                profile_id: "unprofiled-file".into(),
                evidence: Evidence::MetadataOnly,
                size_bytes: 64,
            })
            .collect(),
            ..ScanReport::default()
        };
        let files = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: [Some(11), Some(12), None, Some(13)]
                .into_iter()
                .map(|inode| {
                    inode.map(|inode| FileObject {
                        mount: 10,
                        device: 12,
                        inode,
                        born_seconds: 1_700_000_000,
                        born_nanos: 0,
                        modified: Some((1_700_000_000, 0)),
                        changed: Some((1_700_000_000, 0)),
                    })
                })
                .collect(),
        };
        let graph = ds_discovery::projection::snapshot(&scan, DOMAIN, at, at).unwrap();
        catalog
            .record_scan_with_file_objects(
                &run,
                &graph,
                &scan,
                &["/synthetic".into()],
                true,
                Some(&files),
            )
            .unwrap();
        let source = capture(&catalog.connection, &run).unwrap().0;
        for (report, ordinals) in [(&report_id, vec![1, 0]), (&untracked_id, vec![1, 2])] {
            let lineage = FormatLineage::from_apache_auth_files(
                FormatSnapshot::with_credential_values(
                    at,
                    vec![
                        (
                            Format::ApacheAuthConfig,
                            CredentialValueKind::Reference.into(),
                        ),
                        (Format::Htpasswd, CredentialValueKind::Unclassified.into()),
                    ],
                    None,
                )
                .unwrap(),
                ApacheAuthFiles {
                    declarations: vec![Declaration {
                        scope: Scope::Directory,
                        file: FileReference::Selected { occurrence: 1 },
                    }],
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: source.clone(),
                ordinals,
            })
            .unwrap();
            catalog.put_format(report, lineage.format()).unwrap();
            catalog.put_format_lineage(report, &lineage).unwrap();
            assert_eq!(catalog.read_format_lineage(report).unwrap(), Some(lineage));
        }
        let projected = catalog
            .export_format_lineage_source(&report_id, 72)
            .unwrap();
        assert_eq!(
            projected.lineage().recorded_sources().unwrap().ordinals,
            [1, 0]
        );
        assert_eq!(
            catalog.snapshot_record(&run).unwrap().as_ref(),
            Some(projected.scan())
        );
        assert_eq!(
            FormatLineageSource::decode(&projected.encode().unwrap()),
            Some(projected)
        );
        assert_eq!(
            catalog.export_format_lineage_source(&untracked_id, 72),
            Err(InvalidRecord)
        );

        use ds_domain::scan_lineage::{capture::Writer as _, ScanLineage};
        let ns = ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let declarations = serde_json::to_vec(&json!([
            {"occurrence":0,"workload":8,"observed_ns":ns,"valid_from_ns":ns},
            {"occurrence":1,"workload":9,"observed_ns":ns,"valid_from_ns":ns},
            {"occurrence":2,"workload":10,"observed_ns":ns,"valid_from_ns":ns},
            {"occurrence":3,"workload":11,"observed_ns":ns,"valid_from_ns":ns},
        ]))
        .unwrap();
        let attachment = ScanLineage::from_reference_bytes(
            catalog.snapshot_record(&run).unwrap().unwrap(),
            &declarations,
        )
        .unwrap();
        assert_eq!(
            catalog.put_lineage_with_receipt(&run, &attachment).unwrap(),
            1
        );

        let empty = ReviewRequest::new(None, None, Some(0)).unwrap();
        let before = catalog
            .review_apache_auth_workloads(&report_id, &empty)
            .unwrap();
        assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
        let pinned = ReviewRequest::new(None, None, Some(1)).unwrap();
        let review = catalog
            .review_apache_auth_workloads(&report_id, &pinned)
            .unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(1));
        assert_eq!(report.files.len(), 2);
        assert_eq!(report.files[0].ordinal, 1);
        assert_eq!(report.files[0].declarations.active[0].workload(), 9);
        assert_eq!(report.files[1].ordinal, 0);
        assert_eq!(report.files[1].settings[0].scope, Scope::Directory);
        assert_eq!(report.files[1].declarations.active[0].workload(), 8);
        let graph = review.graph().unwrap();
        let nodes = serde_json::to_string(&graph.graph().nodes).unwrap();
        assert!(nodes.contains("workload.consumer.8"));
        assert!(!nodes.contains("workload.consumer.10"));
        assert_eq!(
            catalog.review_apache_auth_workloads(&untracked_id, &pinned),
            Err(InvalidRecord)
        );

        let git_id = RunId::parse("git-report").unwrap();
        let git = FormatLineage::from_git_credential_files(
            FormatSnapshot::with_credential_values(
                at,
                vec![
                    (
                        Format::GitCredentialConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (
                        Format::HttpCredentialUrlList,
                        CredentialValueKind::Literal.into(),
                    ),
                ],
                None,
            )
            .unwrap(),
            GitCredentialFiles {
                includes_declared: false,
                declarations: vec![git_credential_files::Declaration {
                    scope: git_credential_files::Scope::UrlScoped,
                    helper: Helper::Store {
                        file: FileReference::Selected { occurrence: 1 },
                    },
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: source.clone(),
            ordinals: vec![1, 0],
        })
        .unwrap();
        catalog.put_format(&git_id, git.format()).unwrap();
        catalog.put_format_lineage(&git_id, &git).unwrap();
        let review = catalog
            .review_git_credential_workloads(&git_id, &pinned)
            .unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(1));
        assert_eq!(report.files[0].ordinal, 1);
        assert_eq!(report.files[0].declarations.active[0].workload(), 9);
        assert_eq!(report.files[1].ordinal, 0);
        assert_eq!(report.files[1].declarations.active[0].workload(), 8);
        assert_eq!(
            report.files[1].settings[0].scope,
            git_credential_files::Scope::UrlScoped
        );
        assert!(review.graph().is_some());
        assert_eq!(
            catalog.review_git_credential_workloads(&report_id, &pinned),
            Err(InvalidRecord)
        );

        let ansible_id = RunId::parse("ansible-review").unwrap();
        let lineage = FormatLineage::from_ansible_vault_files(
            FormatSnapshot::with_credential_values(
                "2026-03-01T00:00:01Z",
                vec![
                    (
                        Format::AnsibleVaultConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::OtherText, Default::default()),
                    (Format::AnsibleVaultEnvelope, Default::default()),
                ],
                None,
            )
            .unwrap(),
            AnsibleVaultFiles {
                declarations: vec![ansible_vault_files::Declaration {
                    origin: Origin::VaultIdentity,
                    source: FileReference::Selected { occurrence: 1 },
                    vaults: vec![2],
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: source.clone(),
            ordinals: vec![1, 0, 3],
        })
        .unwrap();
        catalog.put_format(&ansible_id, lineage.format()).unwrap();
        catalog.put_format_lineage(&ansible_id, &lineage).unwrap();
        let review = catalog
            .review_ansible_vault_workloads(&ansible_id, &pinned)
            .unwrap();
        let replay = AnsibleVaultWorkloadReview::decode(&review.encode().unwrap()).unwrap();
        let report = replay.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(1));
        assert_eq!(
            report
                .files
                .iter()
                .map(|file| file.ordinal)
                .collect::<Vec<_>>(),
            [1, 0, 3]
        );
        assert_eq!(report.files[1].settings[0].role, "password-source");
        assert_eq!(report.files[2].settings[0].role, "vault-envelope");
        assert_eq!(report.files[2].declarations.active[0].workload(), 11);
        let graph = replay.graph().unwrap();
        let link = graph
            .graph()
            .relationships
            .iter()
            .find(|edge| edge.from_id == "sample.02" && edge.to_id == "sample.01")
            .unwrap();
        assert_eq!(link.confidence, ds_domain::graph::Confidence::Inferred);
        assert!(!graph
            .graph()
            .nodes
            .iter()
            .any(|node| node.id() == "workload.consumer.10"));

        let earlier = ReviewRequest::new(Some(at.into()), None, Some(1)).unwrap();
        let earlier = catalog
            .review_ansible_vault_workloads(&ansible_id, &earlier)
            .unwrap();
        assert!(!earlier.report().unwrap().declaration_links_effective);
        assert!(!earlier
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id.starts_with("ansible-vault-file.")));
        assert_eq!(
            catalog.review_ansible_vault_workloads(&git_id, &pinned),
            Err(InvalidRecord)
        );

        use ds_domain::formats::lineage::ssh_config_files::{
            FileDeclaration, FileRole, Scope as SshScope, ScopeKind, SshConfigFiles,
        };
        let ssh_id = RunId::parse("ssh-config-review").unwrap();
        let ssh = FormatLineage::from_ssh_config_files(
            FormatSnapshot::with_credential_values(
                "2026-03-01T00:00:01Z",
                vec![
                    (
                        Format::SshClientConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::OpensshEncryptedPrivateKey, Default::default()),
                    (Format::OtherText, Default::default()),
                ],
                None,
            )
            .unwrap(),
            SshConfigFiles {
                scopes: [ScopeKind::Global, ScopeKind::Host]
                    .into_iter()
                    .map(|kind| SshScope {
                        kind,
                        files: vec![FileDeclaration {
                            role: FileRole::Identity,
                            file: FileReference::Selected { occurrence: 1 },
                        }],
                        deferred_includes: 0,
                    })
                    .collect(),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: source.clone(),
            ordinals: vec![1, 3, 0],
        })
        .unwrap();
        catalog.put_format(&ssh_id, ssh.format()).unwrap();
        catalog.put_format_lineage(&ssh_id, &ssh).unwrap();
        let review = catalog
            .review_ssh_config_workloads(&ssh_id, &pinned)
            .unwrap();
        let replay = SshConfigWorkloadReview::decode(&review.encode().unwrap()).unwrap();
        let report = replay.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(1));
        assert_eq!(
            report
                .files
                .iter()
                .map(|file| file.review.ordinal)
                .collect::<Vec<_>>(),
            [1, 3]
        );
        assert_eq!(report.files[0].review.declarations.active[0].workload(), 9);
        assert_eq!(report.files[1].review.declarations.active[0].workload(), 11);
        assert_eq!(report.files[1].format, "openssh-encrypted-private-key");
        assert_eq!(
            report.files[1]
                .review
                .settings
                .iter()
                .map(|setting| (setting.block, setting.role))
                .collect::<Vec<_>>(),
            [(1, "IdentityFile"), (2, "IdentityFile")]
        );
        let graph = replay.graph().unwrap();
        let relationships = &graph.graph().relationships;
        assert_eq!(
            relationships
                .iter()
                .filter(|edge| edge.from_id == "sample.00" && edge.to_id == "sample.01")
                .count(),
            1
        );
        assert!(relationships
            .iter()
            .any(|edge| { edge.from_id == "workload.consumer.9" && edge.to_id == "sample.00" }));
        assert!(relationships
            .iter()
            .all(|edge| edge.from_id != "workload.consumer.8"));
        let empty = ReviewRequest::new(None, None, Some(0)).unwrap();
        let empty = catalog
            .review_ssh_config_workloads(&ssh_id, &empty)
            .unwrap();
        assert!(empty.report().unwrap().reference_coverage.receipt.is_none());
        assert!(empty.report().unwrap().files.iter().all(|file| file
            .review
            .declarations
            .active
            .is_empty()));
        let before = ReviewRequest::new(Some(at.into()), None, Some(1)).unwrap();
        let before = catalog
            .review_ssh_config_workloads(&ssh_id, &before)
            .unwrap();
        assert!(!before.report().unwrap().declaration_links_effective);
        assert!(before
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .all(|edge| edge.from_id != "sample.00"));
        assert_eq!(
            catalog.review_ssh_config_workloads(&ansible_id, &pinned),
            Err(InvalidRecord)
        );

        use ds_domain::x509::{
            comparison::Comparison, CertificateFile, RecordedCertificateSources, X509Store,
        };
        let configuration_id = RunId::parse("nginx-tls").unwrap();
        let proof_id = RunId::parse("nginx-server-proof").unwrap();
        let configuration = FormatLineage::from_nginx_tls_files(
            FormatSnapshot::with_credential_values(
                at,
                vec![
                    (
                        Format::NginxTlsConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::CertificatePem, Default::default()),
                ],
                None,
            )
            .unwrap(),
            NginxTlsFiles {
                has_includes: false,
                declarations: [2, 4]
                    .map(|block| nginx_tls_files::Declaration {
                        scope: nginx_tls_files::Scope::Server,
                        role: nginx_tls_files::Role::Certificate,
                        block: Some(block),
                        file: FileReference::Selected { occurrence: 1 },
                    })
                    .into(),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: source.clone(),
            ordinals: vec![1, 0],
        })
        .unwrap();
        catalog
            .put_format(&configuration_id, configuration.format())
            .unwrap();
        catalog
            .put_format_lineage(&configuration_id, &configuration)
            .unwrap();
        let certificates = Comparison::decode(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/x509-comparison-v1.json"
        )))
        .unwrap();
        let proof = X509Snapshot::decode(&certificates.captures()[0].encode().unwrap())
            .unwrap()
            .with_verified_path(vec![0, 1], false)
            .unwrap()
            .with_recorded_sources(RecordedCertificateSources {
                bundle_page: None,
                capture: source,
                files: vec![
                    CertificateFile {
                        ordinal: 0,
                        certificates: vec![0],
                    },
                    CertificateFile {
                        ordinal: 3,
                        certificates: vec![1, 2],
                    },
                ],
            })
            .unwrap();
        catalog.put_x509(&proof_id, &proof).unwrap();
        let certificate_review = |through| {
            let request = json!({"schema_version":1,"certificate_report":proof_id.as_str(),"references_through":through});
            let request =
                nginx_tls::Request::decode(&serde_json::to_vec(&request).unwrap()).unwrap();
            catalog
                .review_nginx_tls_certificates(&configuration_id, &request)
                .unwrap()
        };
        let initial = certificate_review(0);
        assert_eq!(
            initial.report().unwrap().nginx.reference_coverage.receipt,
            None
        );
        let saved = certificate_review(1);
        let saved = nginx_tls::Review::decode(&saved.encode().unwrap()).unwrap();
        let report = saved.report().unwrap();
        assert_eq!(report.nginx.reference_coverage.declared, 4);
        assert_eq!(report.nginx.files[0].declarations.active[0].workload(), 9);
        assert_eq!(report.nginx.files[1].declarations.active[0].workload(), 8);
        assert_eq!(report.bindings[0].ordinal, 0);
    }

    #[test]
    fn reviews_and_exports_cargo_registry_lineage_at_its_recorded_positions() {
        use ds_domain::formats::{
            lineage::{
                cargo_registry::{CargoRegistrySources, CredentialFile},
                cargo_registry_workloads::comparison::{
                    storage::{Archive, SourceReports, Store as _},
                    Alignment, Comparison, WorkloadPair,
                },
                RecordedFormatSources, Store as _,
            },
            CredentialValueKind, FormatStore,
        };
        use ds_domain::{
            graph::timestamp,
            scan_lineage::{capture::Writer, ScanLineage},
        };
        let at = "2026-03-01T00:00:00Z";
        let observed_at = "2026-03-02T00:00:00Z";
        let run = RunId::parse("cargo-scan").unwrap();
        let mut catalog = catalog();
        let scan_report = ScanReport {
            visited: 3,
            regular_file_visits: 3,
            unmatched_regular_file_visits: 3,
            candidates: [
                "/synthetic/credential",
                "/synthetic/manifest",
                "/synthetic/untracked",
            ]
            .into_iter()
            .map(|path| Candidate {
                path_hex: path_hex(path.as_bytes()),
                kind: CandidateKind::UnprofiledFile,
                profile_id: "unprofiled-file".into(),
                evidence: Evidence::MetadataOnly,
                size_bytes: 32,
            })
            .collect(),
            ..ScanReport::default()
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: [11, 12]
                .into_iter()
                .map(|inode| {
                    Some(FileObject {
                        mount: 10,
                        device: 12,
                        inode,
                        born_seconds: 1_700_000_000,
                        born_nanos: 0,
                        modified: Some((1_700_000_000, 0)),
                        changed: Some((1_700_000_000, 0)),
                    })
                })
                .chain([None])
                .collect(),
        };
        let graph = ds_discovery::projection::snapshot(&scan_report, DOMAIN, at, at).unwrap();
        catalog
            .record_scan_with_file_objects(
                &run,
                &graph,
                &scan_report,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let bound = capture(&catalog.connection, &run).unwrap().0;
        let lineage_at = |capture, observed_at, ordinals| {
            FormatLineage::from_cargo_registry(
                FormatSnapshot::with_credential_values(
                    observed_at,
                    vec![
                        (Format::Toml, Default::default()),
                        (
                            Format::CargoRegistryCredentials,
                            CredentialValueKind::Literal.into(),
                        ),
                    ],
                    None,
                )
                .unwrap(),
                CargoRegistrySources {
                    unmatched: 1,
                    ambiguous: 0,
                    files: vec![CredentialFile {
                        position: 1,
                        empty_tokens: 0,
                        literal_tokens: 1,
                    }],
                },
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources { capture, ordinals })
            .unwrap()
        };
        let good = lineage_at(bound.clone(), observed_at, vec![1, 0]);
        let untracked = RunId::parse("cargo-untracked").unwrap();
        for (id, lineage) in [
            ("cargo-good", &good),
            (
                untracked.as_str(),
                &lineage_at(bound, observed_at, vec![1, 2]),
            ),
        ] {
            let id = RunId::parse(id).unwrap();
            catalog.put_format(&id, lineage.format()).unwrap();
            catalog.put_format_lineage(&id, lineage).unwrap();
            catalog.put_format_lineage(&id, lineage).unwrap();
            assert_eq!(
                catalog.read_format_lineage(&id).unwrap().as_ref(),
                Some(lineage)
            );
        }
        let id = RunId::parse("cargo-good").unwrap();
        let source = catalog.export_format_lineage_source(&id, 71).unwrap();
        assert_eq!(source.lineage(), &good);
        assert_eq!(
            source.scan(),
            &catalog.snapshot_record(&run).unwrap().unwrap()
        );
        assert_eq!(
            FormatLineageSource::decode(&source.encode().unwrap()),
            Some(source)
        );
        assert_eq!(
            catalog.export_format_lineage_source(&RunId::parse("cargo-untracked").unwrap(), 71),
            Err(InvalidRecord)
        );

        let zero = ReviewRequest::new(None, None, Some(0)).unwrap();
        let before = catalog.review_cargo_registry_workloads(&id, &zero).unwrap();
        assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
        let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
        let declared = serde_json::to_vec(&json!([
            {"occurrence":0,"workload":8,"observed_ns":ns(at),"valid_from_ns":ns(at)},
            {"occurrence":0,"workload":9,"observed_ns":ns(at),"valid_from_ns":ns(at),"valid_to_ns":ns(observed_at)},
            {"occurrence":0,"workload":10,"observed_ns":ns("2026-03-03T00:00:00Z"),"valid_from_ns":ns(at)},
            {"occurrence":1,"workload":7,"observed_ns":ns(at),"valid_from_ns":ns(at)},
            {"occurrence":2,"workload":11,"observed_ns":ns(at),"valid_from_ns":ns(at)},
        ])).unwrap();
        let scan = catalog.snapshot_record(&run).unwrap().unwrap();
        let attachment = ScanLineage::from_reference_bytes(scan, &declared).unwrap();
        assert_eq!(
            catalog.put_lineage_with_receipt(&run, &attachment).unwrap(),
            1
        );
        let latest = catalog
            .review_cargo_registry_workloads(&id, &ReviewRequest::new(None, None, None).unwrap())
            .unwrap();
        assert_eq!(
            catalog.review_cargo_registry_workloads(&id, &zero).unwrap(),
            before
        );
        let pinned = ReviewRequest::new(None, None, Some(1)).unwrap();
        assert_eq!(
            catalog
                .review_cargo_registry_workloads(&id, &pinned)
                .unwrap(),
            latest
        );
        let report = latest.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, Some(1));
        assert_eq!(report.reference_coverage.declared, 5);
        assert_eq!(
            report
                .files
                .iter()
                .map(|file| file.ordinal)
                .collect::<Vec<_>>(),
            [1, 0]
        );
        assert_eq!(report.files[0].declarations.active[0].workload(), 7);
        assert_eq!(
            report.files[1]
                .declarations
                .active
                .iter()
                .map(|item| item.workload())
                .collect::<Vec<_>>(),
            [8]
        );
        assert_eq!(report.files[1].declarations.ended, 1);
        assert_eq!(report.files[1].declared_after_known_at, 1);
        assert_eq!(
            catalog.review_cargo_registry_workloads(
                &RunId::parse("cargo-untracked").unwrap(),
                &pinned
            ),
            Err(InvalidRecord)
        );
        let earlier =
            ReviewRequest::new(Some(at.into()), Some(observed_at.into()), Some(1)).unwrap();
        let earlier = catalog
            .review_cargo_registry_workloads(&id, &earlier)
            .unwrap();
        assert!(!earlier.report().unwrap().registry_links_effective);
        assert!(earlier
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .all(|edge| edge.from_id.starts_with("workload.consumer.")));

        let later_at = "2026-03-04T00:00:00Z";
        let later_observed = "2026-03-05T00:00:00Z";
        let later_run = RunId::parse("cargo-later-scan").unwrap();
        let later_report = RunId::parse("cargo-later-report").unwrap();
        let graph =
            ds_discovery::projection::snapshot(&scan_report, DOMAIN, later_at, later_at).unwrap();
        catalog
            .record_scan_with_file_objects(
                &later_run,
                &graph,
                &scan_report,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let later_lineage = lineage_at(
            capture(&catalog.connection, &later_run).unwrap().0,
            later_observed,
            vec![0, 1],
        );
        catalog
            .put_format(&later_report, later_lineage.format())
            .unwrap();
        catalog
            .put_format_lineage(&later_report, &later_lineage)
            .unwrap();
        let later_before_attachment = catalog
            .review_cargo_registry_workloads(&later_report, &pinned)
            .unwrap();
        let archive = Archive {
            sources: SourceReports::new([id.clone(), later_report.clone()]).unwrap(),
            comparison: Comparison::new(
                latest,
                later_before_attachment,
                Alignment { workloads: vec![] },
            )
            .unwrap(),
        };
        let archive_id = RunId::parse("cargo-archive-00").unwrap();
        catalog
            .connection
            .execute_batch("DROP TABLE partition_plan_archives; DROP TABLE file_version_reason_positions; DROP TABLE networkmanager_comparisons; DROP TABLE kubernetes_comparison_source_bindings; DROP TABLE kubernetes_source_bindings; DROP TABLE extended_terraform_reads; DROP TABLE nginx_tls_certificate_comparisons; DROP TABLE x509_request_comparisons; DROP TABLE apache_tls_certificate_comparisons; DROP TABLE partition_capture_plans; DROP TABLE postgres_client_certificate_comparisons; DROP TABLE cargo_registry_workload_comparisons; PRAGMA user_version=41")
            .unwrap();
        assert!(catalog
            .list_cargo_registry_workload_comparisons(None)
            .unwrap()
            .runs
            .is_empty());
        assert_eq!(
            catalog.put_cargo_registry_workload_comparison(&archive_id, &archive),
            Err(InvalidRecord)
        );
        let tx = catalog.connection.transaction().unwrap();
        crate::graph::local::upgrade(&tx).unwrap();
        tx.commit().unwrap();
        catalog
            .put_cargo_registry_workload_comparison(&archive_id, &archive)
            .unwrap();
        let late_scan = catalog.snapshot_record(&later_run).unwrap().unwrap();
        let declarations = json!([
            {"occurrence":1,"workload":12,"observed_ns":ns(later_at),"valid_from_ns":ns(later_at)}
        ])
        .to_string();
        let late_declarations =
            ScanLineage::from_reference_bytes(late_scan, declarations.as_bytes()).unwrap();
        assert_eq!(
            catalog
                .put_lineage_with_receipt(&later_run, &late_declarations)
                .unwrap(),
            2
        );
        catalog
            .put_cargo_registry_workload_comparison(&archive_id, &archive)
            .unwrap();
        let reopened = catalog
            .read_cargo_registry_workload_comparison(&archive_id)
            .unwrap()
            .unwrap();
        assert_eq!(reopened, archive.comparison);
        assert_eq!(
            reopened.report().unwrap().later.reference_coverage.receipt,
            None
        );
        let [earlier_request, _] = reopened.replay_requests().unwrap();
        let aligned = Archive {
            sources: SourceReports::new([id.clone(), later_report.clone()]).unwrap(),
            comparison: Comparison::new(
                catalog
                    .review_cargo_registry_workloads(&id, &earlier_request)
                    .unwrap(),
                catalog
                    .review_cargo_registry_workloads(
                        &later_report,
                        &ReviewRequest::new(None, None, Some(2)).unwrap(),
                    )
                    .unwrap(),
                Alignment {
                    workloads: vec![WorkloadPair {
                        earlier: 8,
                        later: 12,
                    }],
                },
            )
            .unwrap(),
        };
        assert_eq!(
            catalog.put_cargo_registry_workload_comparison(&archive_id, &aligned),
            Err(crate::StorageError::Conflict)
        );
        let reversed = Archive {
            sources: SourceReports::new([later_report, id]).unwrap(),
            comparison: Comparison::decode(&archive.comparison.encode().unwrap()).unwrap(),
        };
        assert_eq!(
            catalog.put_cargo_registry_workload_comparison(
                &RunId::parse("cargo-wrong-binding").unwrap(),
                &reversed
            ),
            Err(InvalidRecord)
        );
        for index in 1..=16 {
            let run = RunId::parse(&format!("cargo-archive-{index:02}")).unwrap();
            catalog
                .put_cargo_registry_workload_comparison(&run, &aligned)
                .unwrap();
        }
        let page = catalog
            .list_cargo_registry_workload_comparisons(None)
            .unwrap();
        assert_eq!(page.runs.len(), 16);
        assert_eq!(page.runs[0].earlier_report, "cargo-good");
        assert_eq!(page.runs[0].later_report, "cargo-later-report");
        assert_eq!(page.runs[0].review.later.reference_receipt, None);
        let after = RunId::parse(&page.next_after.unwrap()).unwrap();
        let next = catalog
            .list_cargo_registry_workload_comparisons(Some(&after))
            .unwrap();
        assert_eq!(next.runs[0].review.later.reference_receipt, Some(2));
        assert!(next.next_after.is_none());
        catalog
            .verify_cargo_registry_comparisons(&catalog.connection)
            .unwrap();
        let change =
            "UPDATE cargo_registry_workload_comparisons SET earlier_report_id=?1 WHERE run_id=?2";
        assert!(catalog
            .connection
            .execute(change, params![untracked.as_str(), archive_id.as_str()])
            .is_err());
        catalog
            .connection
            .execute_batch("DROP TRIGGER cargo_registry_workload_comparison_no_update")
            .unwrap();
        catalog
            .connection
            .execute(change, params![untracked.as_str(), archive_id.as_str()])
            .unwrap();
        assert_eq!(
            catalog.read_cargo_registry_workload_comparison(&archive_id),
            Err(Corrupt)
        );
        assert_eq!(
            catalog.verify_cargo_registry_comparisons(&catalog.connection),
            Err(Corrupt)
        );
    }

    #[test]
    fn gradle_comparison_replays_both_bound_scans_at_the_saved_cutoffs() {
        use ds_domain::{
            formats::{
                lineage::{
                    gradle_files::GradleFiles,
                    gradle_workloads::comparison::{storage::Store as _, Alignment},
                    FileReference, RecordedFormatSources, Store as _,
                },
                CredentialValueKind, FormatStore,
            },
            graph::timestamp,
            scan_lineage::{capture::Writer, ScanLineage},
        };

        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let mut catalog = catalog();
        let report = ScanReport {
            visited: 2,
            regular_file_visits: 2,
            unmatched_regular_file_visits: 2,
            candidates: ["/synthetic/config", "/synthetic/store"]
                .into_iter()
                .map(|path| Candidate {
                    path_hex: path_hex(path.as_bytes()),
                    kind: CandidateKind::UnprofiledFile,
                    profile_id: "unprofiled-file".into(),
                    evidence: Evidence::MetadataOnly,
                    size_bytes: 32,
                })
                .collect(),
            ..ScanReport::default()
        };
        let objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: [11, 12]
                .into_iter()
                .map(|inode| {
                    Some(FileObject {
                        mount: 10,
                        device: 12,
                        inode,
                        born_seconds: 1_700_000_000,
                        born_nanos: 0,
                        modified: Some((1_700_000_000, 0)),
                        changed: Some((1_700_000_000, 0)),
                    })
                })
                .collect(),
        };
        let earlier_scan = RunId::parse("other-scan").unwrap();
        let later_scan = RunId::parse("gradle-scan").unwrap();
        for (run, at) in [(&earlier_scan, earlier_at), (&later_scan, later_at)] {
            let graph = ds_discovery::projection::snapshot(&report, DOMAIN, at, at).unwrap();
            catalog
                .record_scan_with_file_objects(
                    run,
                    &graph,
                    &report,
                    &["/synthetic".into()],
                    true,
                    Some(&objects),
                )
                .unwrap();
        }
        let attach = |catalog: &mut SqliteGraphCatalog, run, at, workload| {
            let ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
            let scan = catalog.snapshot_record(run).unwrap().unwrap();
            let references = serde_json::to_vec(&json!([
                {"workload":workload,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns}
            ]))
            .unwrap();
            let lineage = ScanLineage::from_reference_bytes(scan, &references).unwrap();
            catalog.put_lineage_with_receipt(run, &lineage).unwrap()
        };
        assert_eq!(attach(&mut catalog, &earlier_scan, earlier_at, 99), 1);
        let store_report = |catalog: &mut SqliteGraphCatalog, name, scan, at, files| {
            let report = RunId::parse(name).unwrap();
            let lineage = FormatLineage::from_gradle_files(
                FormatSnapshot::with_credential_values(
                    at,
                    vec![
                        (
                            Format::GradleProperties,
                            CredentialValueKind::Reference.into(),
                        ),
                        (Format::JksKeystore, Default::default()),
                    ],
                    None,
                )
                .unwrap(),
                files,
            )
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: capture(&catalog.connection, scan).unwrap().0,
                ordinals: vec![0, 1],
            })
            .unwrap();
            catalog.put_format(&report, lineage.format()).unwrap();
            catalog.put_format_lineage(&report, &lineage).unwrap();
            report
        };
        let key_store = || GradleFiles {
            system_key_store: Some(FileReference::Selected { occurrence: 1 }),
            ..Default::default()
        };
        let earlier_report = store_report(
            &mut catalog,
            "earlier-report",
            &earlier_scan,
            earlier_at,
            key_store(),
        );
        let later_report = store_report(
            &mut catalog,
            "gradle-report",
            &later_scan,
            later_at,
            key_store(),
        );
        store_report(
            &mut catalog,
            "other-format-report",
            &later_scan,
            later_at,
            GradleFiles {
                system_trust_store: Some(FileReference::Selected { occurrence: 1 }),
                ..Default::default()
            },
        );
        let first_view = catalog
            .review_gradle_workloads(
                &earlier_report,
                &ReviewRequest::new(
                    Some("2026-03-01T00:00:00.123456789Z".into()),
                    Some("2026-03-01T00:00:00.987654321Z".into()),
                    Some(1),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            first_view.report().unwrap().reference_coverage.receipt,
            Some(1)
        );
        let before = catalog
            .review_gradle_workloads(
                &later_report,
                &ReviewRequest::new(None, None, Some(1)).unwrap(),
            )
            .unwrap();
        assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
        let saved =
            GradleComparison::new(first_view, before, Alignment { workloads: vec![] }).unwrap();
        let archive = RunId::parse("gradle-archive").unwrap();
        catalog
            .put_gradle_workload_comparison(&archive, &saved)
            .unwrap();
        assert_eq!(attach(&mut catalog, &later_scan, later_at, 18), 2);

        let replay = |sources| {
            catalog.replay_gradle_workload_comparison(
                &archive,
                &GradleReplayRequest::decode(sources).unwrap(),
            )
        };
        assert_eq!(
            replay(br#"{"schema_version":1,"earlier":"earlier-report","later":"gradle-report"}"#),
            Ok(saved)
        );
        for sources in [
            br#"{"schema_version":1,"earlier":"gradle-report","later":"earlier-report"}"#
                .as_slice(),
            br#"{"schema_version":1,"earlier":"earlier-report","later":"other-format-report"}"#,
            br#"{"schema_version":1,"earlier":"earlier-report","later":"missing-report"}"#,
        ] {
            assert_eq!(replay(sources), Err(InvalidRecord));
        }
        let read = |through| {
            catalog.review_gradle_workloads(
                &later_report,
                &ReviewRequest::new(None, None, Some(through)).unwrap(),
            )
        };
        let current = read(2).unwrap();
        let current_report = current.report().unwrap();
        assert_eq!(
            current_report.capture,
            &capture(&catalog.connection, &later_scan).unwrap().0
        );
        assert_eq!(current_report.reference_coverage.receipt, Some(2));
        assert_eq!(
            current_report.files[1].declarations.active[0].workload(),
            18
        );
        assert!(read(3).is_err());
    }

    #[test]
    fn archived_sops_recipient_impact_retains_both_capture_cutoffs() {
        use ds_domain::{
            formats::{
                occurrence_review::capture_impact::comparison::{storage::Store, Outcome, Request},
                sops_providers::{Provider, Providers},
            },
            scan_lineage::{capture::Writer, ScanLineage},
        };
        use std::path::PathBuf;
        let run = |id| RunId::parse(id).unwrap();
        let earlier = run("sops-earlier");
        let later = run("sops-later");
        let earlier_at = "2026-03-01T00:00:00Z";
        let later_at = "2026-03-02T00:00:00Z";
        let scope = [PathBuf::from("/synthetic")];
        let scan = ScanReport {
            visited: 1,
            regular_file_visits: 1,
            unmatched_regular_file_visits: 1,
            candidates: vec![Candidate {
                path_hex: path_hex(b"/synthetic/configuration"),
                kind: CandidateKind::UnprofiledFile,
                profile_id: "unprofiled-file".into(),
                evidence: Evidence::MetadataOnly,
                size_bytes: 64,
            }],
            ..ScanReport::default()
        };
        let tracked = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: vec![Some(FileObject {
                mount: 10,
                device: 12,
                inode: 13,
                born_seconds: 1_700_000_000,
                born_nanos: 0,
                modified: Some((1_700_000_000, 0)),
                changed: Some((1_700_000_000, 0)),
            })],
        };
        let record = |catalog: &SqliteGraphCatalog, scan: &RunId, id: &str, at, provider| {
            let mut providers = Providers::default();
            providers.insert(provider);
            let report = FormatSnapshot::with_credential_values(
                at,
                vec![(Format::SopsDocument, Default::default())],
                None,
            )
            .unwrap()
            .with_sops_providers(vec![providers])
            .unwrap();
            let bytes = super::super::encode_sample(&report, at, false).unwrap();
            let tx = catalog.connection.unchecked_transaction().unwrap();
            super::super::ReportTable::Formats
                .write(&tx, &RunId::parse(id).unwrap(), &bytes)
                .unwrap();
            tx.execute(
                "INSERT INTO verified_occurrence_formats(format_run_id,snapshot_id,ordinal) VALUES(?1,?2,0)",
                params![id, scan.as_str()],
            ).unwrap();
            tx.commit().unwrap();
        };
        let mut catalog = catalog();
        for (capture_id, at, workload, id, provider) in [
            (&earlier, earlier_at, 7, "sops-age", Provider::Age),
            (&later, later_at, 12, "sops-aws", Provider::AwsKms),
        ] {
            let graph = ds_discovery::projection::snapshot(&scan, DOMAIN, at, at).unwrap();
            catalog
                .record_scan_with_file_objects(
                    capture_id,
                    &graph,
                    &scan,
                    &scope,
                    true,
                    Some(&tracked),
                )
                .unwrap();
            let snapshot = catalog.snapshot_record(capture_id).unwrap().unwrap();
            let observed = snapshot.completed_ns();
            let references = serde_json::to_vec(&json!([
                {"occurrence":0,"workload":workload,"observed_ns":observed,"valid_from_ns":observed}
            ]))
            .unwrap();
            let receipt = ScanLineage::from_reference_bytes(snapshot, &references).unwrap();
            catalog
                .put_lineage_with_receipt(capture_id, &receipt)
                .unwrap();
            record(&catalog, capture_id, id, at, provider);
        }
        let request = |cutoffs: Option<(i64, i64)>| {
            let mut value = json!({
                "schema_version":1,
                "label":"sops-document",
                "earlier":{"run":earlier.as_str(),"as_of":earlier_at},
                "later":{"run":later.as_str(),"as_of":later_at},
                "alignment":{"workloads":[{"earlier":7,"later":12}]}
            });
            if let Some((observations, references)) = cutoffs {
                value["through"] = json!(observations);
                value["references_through"] = json!(references);
            }
            Request::decode(&serde_json::to_vec(&value).unwrap()).unwrap()
        };
        let comparison = catalog
            .compare_capture_format_impact(request(None))
            .unwrap();
        let report = comparison.report().unwrap();
        let cutoffs = (report.earlier.through, report.earlier.references_through);
        let families = &report.workloads[0].sops_recipients;
        assert_eq!(families[0].outcome, Outcome::RecordedEarlierOnly);
        assert_eq!(families[2].outcome, Outcome::RecordedLaterOnly);
        let archive = run("sops-impact-review");
        catalog
            .put_capture_impact_comparison(&archive, &comparison)
            .unwrap();

        record(
            &catalog,
            &later,
            "sops-later-additional",
            later_at,
            Provider::Age,
        );
        let current = catalog
            .compare_capture_format_impact(request(None))
            .unwrap();
        assert_eq!(
            current.report().unwrap().workloads[0].sops_recipients[0].outcome,
            Outcome::RecordedAtBoth
        );
        assert_eq!(
            catalog.compare_capture_format_impact(request(Some(cutoffs))),
            Ok(comparison)
        );
        let archived = catalog
            .read_capture_impact_comparison(&archive)
            .unwrap()
            .unwrap();
        assert_eq!(
            archived.report().unwrap().workloads[0].sops_recipients[2].outcome,
            Outcome::RecordedLaterOnly
        );
        catalog.verify().unwrap();
    }

    #[test]
    fn profile_coverage_survives_filters_pages_and_new_observations() {
        let at = "2026-03-01T00:00:00Z";
        let run = RunId::parse("profile-scan").unwrap();
        let mut catalog = catalog();
        let scan_report = ScanReport {
            visited: 25,
            regular_file_visits: 25,
            unmatched_regular_file_visits: 22,
            candidates: (0..25)
                .map(|ordinal| {
                    let dotenv = [1, 21, 24].contains(&ordinal);
                    let suffix = if dotenv { ".env" } else { "" };
                    Candidate {
                        path_hex: path_hex(format!("/synthetic/{ordinal:02}{suffix}").as_bytes()),
                        kind: if dotenv {
                            CandidateKind::ConfigurationCandidate
                        } else {
                            CandidateKind::UnprofiledFile
                        },
                        profile_id: if dotenv { "dotenv" } else { "unprofiled-file" }.into(),
                        evidence: if dotenv {
                            Evidence::FilenameOnly
                        } else {
                            Evidence::MetadataOnly
                        },
                        size_bytes: if ordinal == 2 {
                            MAX_FORMAT_INPUT_BYTES as u64 + 1
                        } else {
                            32
                        },
                    }
                })
                .collect(),
            ..ScanReport::default()
        };
        let mut objects = FileObjectCapture {
            version_diagnostics: None,
            boot_id: *b"12345678-9abc-4def-8123-456789abcdef",
            objects: (0..25)
                .map(|ordinal| {
                    (![0, 24].contains(&ordinal)).then_some(FileObject {
                        mount: 10,
                        device: 12,
                        inode: ordinal + 1,
                        born_seconds: 1_700_000_000,
                        born_nanos: 0,
                        modified: Some((1_700_000_000, 0)),
                        changed: Some((1_700_000_000, 0)),
                    })
                })
                .collect(),
        };
        let graph = ds_discovery::projection::snapshot(&scan_report, DOMAIN, at, at).unwrap();
        catalog
            .record_scan_with_file_objects(
                &run,
                &graph,
                &scan_report,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let scope = [std::path::PathBuf::from("/synthetic")];
        let page = |profile, after, include_headers| {
            catalog
                .plan_pending_format_selection(
                    &run,
                    &scope,
                    ScanScope::Tree,
                    super::super::PendingFormatSelection {
                        include_headers,
                        profile: Some(profile),
                        after,
                        limit: 1,
                    },
                )
                .unwrap()
                .resolve(&scan_report, &objects)
                .unwrap()
        };
        let unknown = page(Profile::UnprofiledFile, None, false);
        assert_eq!(unknown.items[0].ordinal, 3);
        assert_eq!(unknown.next_after, Some(3));
        assert!(unknown.items[0].route.path_hex().is_some());
        assert_eq!(
            page(Profile::UnprofiledFile, unknown.next_after, false).items[0].ordinal,
            4
        );
        assert_eq!(
            page(Profile::UnprofiledFile, None, true).items[0].ordinal,
            2
        );
        let dotenv = page(Profile::Dotenv, None, false);
        assert_eq!(dotenv.items[0].ordinal, 1);
        let dotenv = page(Profile::Dotenv, dotenv.next_after, false);
        assert_eq!(dotenv.items[0].ordinal, 21);
        assert_eq!(dotenv.next_after, None);
        assert!(page(Profile::SshPrivate, None, true).items.is_empty());

        let observe = |catalog: &SqliteGraphCatalog,
                       ordinal: u32,
                       name: &str,
                       sample: &FormatSnapshot| {
            let id = RunId::parse(name).unwrap();
            let prefix_only = sample.sample_evidence(0).unwrap().prefix_only;
            let bytes = super::super::encode_sample(sample, at, prefix_only).unwrap();
            let tx = catalog.connection.unchecked_transaction().unwrap();
            super::super::ReportTable::Formats
                .write(&tx, &id, &bytes)
                .unwrap();
            tx.execute(
                "INSERT INTO verified_occurrence_formats(format_run_id,snapshot_id,ordinal) VALUES(?1,?2,?3)",
                params![id.as_str(), run.as_str(), ordinal]
            ).unwrap();
            tx.commit().unwrap();
        };
        let plain_json = FormatSnapshot::new(at, vec![(Format::JsonObject, false)]).unwrap();
        observe(&catalog, 1, "named", &plain_json);
        observe(&catalog, 3, "unnamed", &plain_json);
        // The locator includes already observed and oversized files. It still
        // needs exact tracked versions, even for an explicitly selected row.
        let locations = |scope: ScanScope, ordinals: &[u32]| {
            catalog.plan_recorded_versions(&run, &["/synthetic".into()], scope, ordinals)
        };
        let located = locations(ScanScope::Tree, &[0, 1, 2, 24])
            .unwrap()
            .resolve(&scan_report, &objects)
            .unwrap();
        assert_eq!(located.items.len(), 2);
        for (row, ordinal) in located.items.iter().zip([1u32, 2]) {
            assert_eq!(row.ordinal, ordinal);
            assert_eq!(
                row.route.path_hex(),
                Some(scan_report.candidates[ordinal as usize].path_hex.as_str())
            );
        }
        let original_boot = std::mem::replace(
            &mut objects.boot_id,
            *b"22345678-9abc-4def-8123-456789abcdef",
        );
        let unresolved = locations(ScanScope::Tree, &[1, 2])
            .unwrap()
            .resolve(&scan_report, &objects)
            .unwrap();
        use super::super::{OccurrenceLocation, PendingFormatRoute, PendingFormatUnresolved};
        let current_locations = locations(ScanScope::Tree, &[0, 1, 2])
            .unwrap()
            .locate(&scan_report, &objects, true)
            .unwrap();
        for ordinal in 0..=2 {
            assert_eq!(
                current_locations[&ordinal],
                OccurrenceLocation::LocationOnly(
                    scan_report.candidates[ordinal as usize].path_hex.clone()
                )
            );
        }
        objects.boot_id = original_boot;
        assert_eq!(unresolved.items.len(), 2);
        assert!(unresolved.items.iter().all(|row| matches!(
            row.route,
            PendingFormatRoute::Unresolved(PendingFormatUnresolved::CaptureEpochMismatch)
        )));
        let current_file = objects.objects[1].take();
        let missing_evidence = locations(ScanScope::Tree, &[1, 2])
            .unwrap()
            .resolve(&scan_report, &objects)
            .unwrap();
        assert!(matches!(
            missing_evidence.items[0].route,
            PendingFormatRoute::Unresolved(PendingFormatUnresolved::VersionEvidenceUnavailable)
        ));
        assert!(missing_evidence.items[1].route.path_hex().is_some());
        objects.objects[1] = current_file;
        let untracked = locations(ScanScope::Tree, &[0, 24]).unwrap();
        assert!(untracked.is_empty() && untracked.has_locations());
        assert_eq!(
            untracked.locate(&scan_report, &objects, false).unwrap()[&0],
            OccurrenceLocation::Untracked
        );
        assert!(locations(ScanScope::Shallow, &[1]).is_err());
        assert!(locations(ScanScope::Tree, &[1, 1]).is_err());
        assert!(locations(ScanScope::Tree, &[25]).is_err());
        let pending = Filter::AwaitingObservation.with_profile(Profile::UnprofiledFile);
        let page = catalog
            .review_occurrence_formats(&run, None, None, pending)
            .unwrap();
        let expected = Coverage {
            observed: 1,
            awaiting_observation: 19,
            above_read_limit: 1,
            untracked: 1,
        };
        assert_eq!(page.profile_coverage(), Some(expected));
        assert_eq!(page.coverage.observed, 2);
        assert_eq!(page.coverage.awaiting_observation, 20);
        assert_eq!(page.items.first().unwrap().position.ordinal, 4);
        assert_eq!(page.window.next_after, Some(19));
        use ds_domain::formats::occurrence_review::ReadGap;
        let all_gaps = Filter::ReadGap { gap: ReadGap::Any };
        let gap_head = catalog
            .review_occurrence_formats(&run, Some(page.window.through), None, all_gaps)
            .unwrap();
        assert_eq!(gap_head.window.next_after, Some(17));
        observe(&catalog, 20, "later", &plain_json);
        let gap_tail = catalog
            .review_occurrence_formats(
                &run,
                Some(gap_head.window.through),
                gap_head.window.next_after,
                all_gaps,
            )
            .unwrap();
        assert_eq!(
            gap_tail
                .items
                .iter()
                .map(|row| row.position.ordinal)
                .collect::<Vec<_>>(),
            [18, 19, 20, 21, 22, 23, 24]
        );
        assert_eq!(
            gap_tail.items.last().unwrap().observation.read_gap(),
            Some(ReadGap::FileVersionUnavailable)
        );
        let unavailable = Filter::ReadGap {
            gap: ReadGap::FileVersionUnavailable,
        }
        .with_profile(Profile::Dotenv);
        let gap = catalog
            .review_occurrence_formats(&run, None, None, unavailable)
            .unwrap();
        assert_eq!(gap.items.len(), 1);
        assert_eq!(gap.items[0].position.ordinal, 24);
        let tail = catalog
            .review_occurrence_formats(
                &run,
                Some(page.window.through),
                page.window.next_after,
                pending,
            )
            .unwrap();
        assert_eq!(tail.profile_coverage(), Some(expected));
        let through = Some(page.window.through);
        let scans = std::slice::from_ref(&run);
        let whole = catalog.capture_format_coverage(scans, through).unwrap();
        let scoped = catalog
            .capture_format_coverage_with_profile(scans, through, Some(Profile::UnprofiledFile))
            .unwrap();
        assert_eq!(scoped.captures(), whole.captures());
        assert_eq!(scoped.through(), whole.through());
        assert_eq!(scoped.profile(), Some(Profile::UnprofiledFile));
        let reads = scoped.profile_reads(0).unwrap();
        assert_eq!(reads.coverage, expected);
        assert_eq!(reads.candidates(), 22);
        assert!(!reads.content_complete());
        let empty = catalog
            .capture_format_coverage_with_profile(scans, through, Some(Profile::SshPrivate))
            .unwrap();
        assert!(empty.profile_reads(0).unwrap().content_complete());
        assert!(!empty.captures()[0].content_complete());
        assert_eq!(
            tail.items
                .iter()
                .map(|row| row.position.ordinal)
                .collect::<Vec<_>>(),
            [20, 22, 23]
        );
        assert!(tail.window.next_after.is_none());
        let evidence = Filter::Evidence {
            label: FormatEvidence::Detected(Format::JsonObject),
        }
        .with_profile(Profile::UnprofiledFile);
        let found = catalog
            .review_occurrence_formats(&run, None, None, evidence)
            .unwrap();
        assert_eq!(
            found
                .items
                .iter()
                .map(|row| row.position.ordinal)
                .collect::<Vec<_>>(),
            [3, 20]
        );
        assert_eq!(found.profile_coverage().unwrap().observed, 2);
        let label = FormatEvidence::PotentialCredentialField;
        let assessed = catalog
            .review_occurrence_formats_with_references(
                &run,
                None,
                None,
                evidence,
                Some(label),
                Some(0),
            )
            .unwrap();
        let counts = assessed.capture_assessment().unwrap().counts();
        assert_eq!(counts.no_match, 3);
        assert_eq!(counts.unassessed, 22);
        assert_eq!(assessed.profile_coverage(), found.profile_coverage());
        assert_eq!(assessed.workload_references().unwrap().through, 0);
        assert_eq!(
            Page::decode(&serde_json::to_vec(&assessed).unwrap()),
            Some(assessed)
        );
        let json = serde_json::to_value(&found).unwrap();
        assert_eq!(json["schema_version"], 5);
        assert_eq!(
            Page::decode(&serde_json::to_vec(&json).unwrap()),
            Some(found)
        );
        for (field, value) in [
            ("/profile_coverage", json!(null)),
            ("/profile_coverage/observed", json!(1)),
            ("/profile_coverage/untracked", json!(3)),
            ("/items/0/position/profile", json!("dotenv")),
            ("/schema_version", json!(2)),
        ] {
            let mut altered = json.clone();
            *altered.pointer_mut(field).unwrap() = value;
            assert!(
                Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
                "{field}"
            );
        }

        use ds_domain::formats::CredentialValueKind::{Empty, Literal};
        let cargo = Format::CargoRegistryCredentials;
        let sample = |format, kind: ds_domain::formats::CredentialValueKind| {
            FormatSnapshot::with_credential_values(at, vec![(format, kind.into())], None).unwrap()
        };
        let cargo_literal = sample(cargo, Literal);
        let cargo_empty = sample(cargo, Empty);
        observe(
            &catalog,
            5,
            "older-literal",
            &sample(Format::JsonObject, Literal),
        );
        observe(&catalog, 5, "only-format", &cargo_empty);
        for ordinal in (4..=23).filter(|ordinal| *ordinal != 5) {
            observe(
                &catalog,
                ordinal,
                &format!("pair-{ordinal}"),
                &cargo_literal,
            );
        }
        let paired = Filter::EvidencePair {
            first: FormatEvidence::Detected(cargo),
            second: FormatEvidence::CredentialValue(Literal),
        }
        .with_profile(Profile::UnprofiledFile);
        let read = |through, after| {
            catalog.review_occurrence_formats_with_references(
                &run,
                through,
                after,
                paired,
                Some(label),
                Some(0),
            )
        };
        let first = read(None, None).unwrap();
        assert_eq!(
            first
                .items
                .iter()
                .map(|entry| entry.position.ordinal)
                .collect::<Vec<_>>(),
            (4..=20).filter(|ordinal| *ordinal != 5).collect::<Vec<_>>()
        );
        assert_eq!(first.window.next_after, Some(20));
        assert_eq!(first.profile_coverage().unwrap().observed, 20);
        assert_eq!(first.workload_references().unwrap().through, 0);

        observe(&catalog, 22, "empty-after-cutoff", &cargo_empty);
        let pinned = read(Some(first.window.through), first.window.next_after).unwrap();
        assert_eq!(
            pinned
                .items
                .iter()
                .map(|entry| entry.position.ordinal)
                .collect::<Vec<_>>(),
            [22, 23]
        );
        assert!(pinned.window.next_after.is_none());
        assert_eq!(pinned.capture_assessment(), first.capture_assessment());
        let current_head = read(None, None).unwrap();
        let current = read(
            Some(current_head.window.through),
            current_head.window.next_after,
        )
        .unwrap();
        assert_eq!(current.items.len(), 1);
        assert_eq!(current.items[0].position.ordinal, 23);

        let counted = |through, after| {
            catalog
                .review_occurrence_request(
                    &run,
                    OccurrenceReviewRequest {
                        through,
                        after,
                        filter: paired,
                        count_matches: true,
                        ..Default::default()
                    },
                )
                .unwrap()
        };
        let counted_first = counted(Some(first.window.through), None);
        assert_eq!(counted_first.items, first.items);
        assert_eq!(
            counted_first.evidence_matches(),
            Some(EvidenceMatches {
                occurrences: 18,
                prefixes: 0,
                before_page: 0,
            })
        );
        let counted_tail = counted(Some(first.window.through), first.window.next_after);
        assert_eq!(counted_tail.items, pinned.items);
        assert_eq!(
            counted_tail.evidence_matches(),
            Some(EvidenceMatches {
                occurrences: 18,
                prefixes: 0,
                before_page: 16,
            })
        );
        assert_eq!(
            counted(None, None).evidence_matches().unwrap().occurrences,
            17
        );
        let locate = |through, after| {
            catalog.plan_recorded_evidence(&run, &scope, ScanScope::Tree, through, after, paired)
        };
        let (plan, page) = locate(Some(first.window.through), first.window.next_after).unwrap();
        assert_eq!(page, counted_tail);
        let resolved = plan.resolve(&scan_report, &objects).unwrap();
        assert_eq!(
            resolved
                .items
                .iter()
                .map(|row| row.ordinal)
                .collect::<Vec<_>>(),
            [22, 23]
        );
        assert!(resolved
            .items
            .iter()
            .all(|row| row.route.path_hex().is_some()));
        let (_, newest) = locate(None, None).unwrap();
        assert_eq!(newest.evidence_matches().unwrap().occurrences, 17);
        let (empty_plan, empty) = locate(Some(0), None).unwrap();
        assert!(empty_plan.is_empty() && empty.items.is_empty());
        assert!(locate(None, first.window.next_after).is_err());
        assert!(catalog
            .plan_recorded_evidence(&run, &scope, ScanScope::Shallow, None, None, paired)
            .is_err());
        let mut wire = serde_json::to_value(&counted_tail).unwrap();
        assert_eq!(wire["schema_version"], 9);
        assert_eq!(
            Page::decode(&serde_json::to_vec(&wire).unwrap()),
            Some(counted_tail)
        );
        wire["evidence_matches"]["before_page"] = json!(17);
        assert!(Page::decode(&serde_json::to_vec(&wire).unwrap()).is_none());

        let saved = serde_json::to_value(&pinned).unwrap();
        assert_eq!(saved["schema_version"], 6);
        assert_eq!(
            Page::decode(&serde_json::to_vec(&saved).unwrap()),
            Some(pinned)
        );
        for (field, value) in [
            ("/schema_version", json!(5)),
            (
                "/window/filter/observation/second",
                json!("cargo-registry-credentials"),
            ),
            (
                "/items/0/observation/sample/observations/2",
                json!("credential-value-empty"),
            ),
        ] {
            let mut altered = saved.clone();
            *altered.pointer_mut(field).unwrap() = value;
            assert!(
                Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
                "{field}"
            );
        }

        use ds_domain::{
            formats::occurrence_review::{
                capture_impact::{Query, Snapshot as Impact},
                transfer::ImpactRequest,
            },
            graph::timestamp,
            scan_lineage::{capture::Writer, ScanLineage},
        };
        let ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
        let declarations = [1, 4, 5, 22, 23].map(|ordinal| json!({
            "workload": ordinal + 1, "occurrence": ordinal, "observed_ns": ns, "valid_from_ns": ns,
        }));
        let scan = catalog.snapshot_record(&run).unwrap().unwrap();
        let lineage =
            ScanLineage::from_reference_bytes(scan, &serde_json::to_vec(&declarations).unwrap())
                .unwrap();
        assert_eq!(catalog.put_lineage_with_receipt(&run, &lineage).unwrap(), 1);
        let request = ImpactRequest::decode(
            &serde_json::to_vec(&json!({
                "schema_version": 1, "label": "cargo-registry-credentials",
                "second_label": "credential-value-literal", "as_of": at,
            }))
            .unwrap(),
        )
        .unwrap();
        let compute = |through| {
            catalog
                .capture_format_impact(&run, request.query, through, Some(1))
                .unwrap()
        };
        let past = compute(Some(first.window.through));
        assert_eq!(past.report().unwrap().workloads, [5, 23, 24]);
        let latest = compute(None);
        let bytes = latest.encode().unwrap();
        let reopened = Impact::decode(&bytes).unwrap();
        let current = reopened.report().unwrap();
        assert_eq!(current.workloads, [5, 24]);
        assert_eq!(current.referenced_occurrences, 5);
        assert_eq!(current.second_label, Some("credential-value-literal"));

        let page = catalog
            .review_occurrence_formats_with_references(&run, None, None, Filter::All, None, Some(1))
            .unwrap();
        assert_eq!(
            page.workload_impact_query(request.query).unwrap().workloads,
            [5]
        );

        let complete_key = Format::EncryptedPkcs8Pem;
        for (ordinal, id, format) in [
            (
                4,
                "protected-mixed-pem",
                Format::CertificateWithEncryptedPkcs8KeyPem,
            ),
            (5, "header-only-pem", Format::PrivateKeyArmor),
            (22, "protected-standalone-pem", complete_key),
        ] {
            let report = FormatSnapshot::with_credential_values(
                at,
                vec![(format, Default::default())],
                None,
            )
            .unwrap();
            observe(&catalog, ordinal, id, &report);
        }
        let assessment = |through| {
            catalog
                .review_occurrence_formats_with_references(
                    &run,
                    through,
                    None,
                    Filter::All,
                    Some(label),
                    Some(1),
                )
                .unwrap()
        };
        let before = assessment(Some(page.window.through));
        let after = assessment(None);
        let encrypted_count = |page: &Page| {
            page.capture_assessment()
                .unwrap()
                .unassessed_reasons()
                .iter()
                .find(|row| row.reason == UnassessedReason::EncryptedContent)
                .map_or(0, |row| row.count)
        };
        assert_eq!(encrypted_count(&before), 0);
        assert_eq!(encrypted_count(&after), 2);
        let saved = serde_json::to_vec(&after).unwrap();
        assert_eq!(Page::decode(&saved), Some(after));

        let query = Query::new(FormatEvidence::Detected(complete_key), at, None).unwrap();
        let result = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        assert_eq!(result.report().unwrap().workloads, [5, 23]);

        let query = Query::with_labels(
            FormatEvidence::Detected(Format::CertificatePem),
            Some(FormatEvidence::Detected(complete_key)),
            at,
            None,
        )
        .unwrap();
        let result = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        let replay = Impact::decode(&result.encode().unwrap()).unwrap();
        let report = replay.report().unwrap();
        assert_eq!(report.workloads, [5]);
        assert_eq!(report.occurrences.len(), 1);
        assert_eq!(report.occurrences[0].position.ordinal, 4);

        let protected_ssh = Format::OpensshEncryptedPrivateKey;
        let ssh_report = FormatSnapshot::with_credential_values(
            at,
            vec![(protected_ssh, Default::default())],
            None,
        )
        .unwrap();
        observe(&catalog, 23, "protected-openssh", &ssh_report);
        let query = Query::new(FormatEvidence::Detected(protected_ssh), at, None).unwrap();
        let impact = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        let replay = Impact::decode(&impact.encode().unwrap()).unwrap();
        let report = replay.report().unwrap();
        assert_eq!(report.workloads, [24]);
        assert_eq!(report.occurrences[0].position.ordinal, 23);
        assert_eq!(encrypted_count(&assessment(None)), 3);

        let above_limit = Filter::ReadGap {
            gap: ReadGap::AboveReadLimit,
        };
        let before_prefix = catalog
            .review_occurrence_formats(&run, None, None, above_limit)
            .unwrap();
        assert_eq!(before_prefix.items.len(), 1);
        assert_eq!(before_prefix.items[0].position.ordinal, 2);
        let prefix = FormatSnapshot::with_prefix_samples(
            at,
            vec![(Format::SqliteHeader, Default::default())],
            None,
            vec![0],
        )
        .unwrap();
        observe(&catalog, 2, "verified-prefix", &prefix);
        let pinned = catalog
            .review_occurrence_formats(&run, Some(before_prefix.window.through), None, above_limit)
            .unwrap();
        assert_eq!(pinned, before_prefix);
        assert!(catalog
            .review_occurrence_formats(&run, None, None, above_limit)
            .unwrap()
            .items
            .is_empty());
        let header_only = catalog
            .review_occurrence_formats(
                &run,
                None,
                None,
                Filter::ReadGap {
                    gap: ReadGap::PrefixOnly,
                },
            )
            .unwrap();
        assert_eq!(header_only.items.len(), 1);
        assert_eq!(header_only.items[0].position.ordinal, 2);
        let counted_headers = catalog
            .review_occurrence_request(
                &run,
                OccurrenceReviewRequest {
                    filter: Filter::Evidence {
                        label: FormatEvidence::Detected(Format::SqliteHeader),
                    },
                    count_matches: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            counted_headers.evidence_matches(),
            Some(EvidenceMatches {
                occurrences: 1,
                prefixes: 1,
                before_page: 0,
            })
        );
        let wire = serde_json::to_value(&header_only).unwrap();
        assert_eq!(wire["schema_version"], 8);
        assert_eq!(
            Page::decode(&serde_json::to_vec(&wire).unwrap()),
            Some(header_only)
        );

        use crate::graph::partition_capture::TrackedPartition;
        use ds_domain::coverage::ScanScope;
        use std::path::PathBuf;

        let checkpoints = catalog
            .partition_review_cutoffs(
                None,
                Some(before_prefix.window.through),
                &WorkloadReferences::Through(None),
            )
            .unwrap();
        assert_eq!(checkpoints.scans, 1);
        assert_eq!(checkpoints.observations, before_prefix.window.through);
        assert_eq!(checkpoints.references, Some(1));
        let other = RunId::parse("second-capture").unwrap();
        catalog
            .record_scan_with_file_objects(
                &other,
                &graph,
                &scan_report,
                &["/synthetic".into()],
                true,
                Some(&objects),
            )
            .unwrap();
        let roots = [PathBuf::from("/synthetic")];
        let read_scopes = |scans_through| {
            catalog.tracked_partition_page_at(
                [&run, &other]
                    .into_iter()
                    .map(|run| (run, roots.as_slice(), ScanScope::Tree)),
                scans_through,
            )
        };
        assert!(matches!(
            read_scopes(Some(checkpoints.scans)).unwrap().as_slice(),
            [TrackedPartition::Saved(_), TrackedPartition::Missing]
        ));
        assert!(matches!(
            read_scopes(None).unwrap().as_slice(),
            [TrackedPartition::Saved(_), TrackedPartition::Saved(_)]
        ));
        assert!(matches!(read_scopes(Some(3)), Err(InvalidRecord)));
        assert!(matches!(
            catalog.partition_review_cutoffs(Some(3), None, &WorkloadReferences::Omit),
            Err(InvalidRecord)
        ));
        let count = |through, gap| {
            catalog
                .count_capture_evidence(
                    &[other.clone(), run.clone()],
                    through,
                    Filter::ReadGap { gap },
                    || false,
                )
                .unwrap()
        };
        let (through, previous) =
            count(Some(before_prefix.window.through), ReadGap::AboveReadLimit);
        assert_eq!(through, before_prefix.window.through);
        assert_eq!(previous[1].reads.coverage, before_prefix.coverage);
        assert_eq!(
            previous
                .iter()
                .map(|row| row.matching_occurrences)
                .collect::<Vec<_>>(),
            [1, 1]
        );
        let (through, gaps) = count(None, ReadGap::Any);
        assert_eq!(
            gaps.iter()
                .map(|row| row.matching_occurrences)
                .collect::<Vec<_>>(),
            [25, 3]
        );
        let (_, headers) = count(Some(through), ReadGap::PrefixOnly);
        assert_eq!(headers[0].matching_occurrences, 0);
        assert_eq!(headers[1].matching_occurrences, 1);
        assert_eq!(headers[1].matching_prefixes, 1);
        let (_, oversized) = count(Some(through), ReadGap::AboveReadLimit);
        assert_eq!(oversized[0].matching_occurrences, 1);
        assert_eq!(oversized[1].matching_occurrences, 0);

        let scoped = |filter: Filter, through: i64| {
            catalog
                .count_capture_evidence(
                    &[other.clone(), run.clone()],
                    Some(through),
                    filter.with_profile(Profile::Dotenv),
                    || false,
                )
                .unwrap()
                .1
        };
        let evidence = Filter::Evidence {
            label: FormatEvidence::Detected(Format::JsonObject),
        };
        let found = scoped(evidence, through);
        assert_eq!(found[0].matching_occurrences, 0);
        assert_eq!(found[1].matching_occurrences, 1);
        assert_eq!(found[1].reads.prefix_observed, 1);
        let profile = found[1].profile_reads.unwrap();
        assert_eq!(profile.prefix_observed, 0);
        assert_eq!(profile.coverage.observed, 2);
        let detail = catalog
            .review_occurrence_request(
                &run,
                OccurrenceReviewRequest {
                    through: Some(through),
                    filter: evidence.with_profile(Profile::Dotenv),
                    count_matches: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(detail.profile_coverage(), Some(profile.coverage));
        assert_eq!(detail.evidence_matches().unwrap().occurrences, 1);
        assert_eq!(detail.items[0].position.ordinal, 1);

        let gaps = scoped(Filter::ReadGap { gap: ReadGap::Any }, through);
        assert_eq!(gaps[0].matching_occurrences, 3);
        assert_eq!(gaps[1].matching_occurrences, 1);
        let earlier = scoped(
            Filter::ReadGap {
                gap: ReadGap::AboveReadLimit,
            },
            before_prefix.window.through,
        );
        assert_eq!(earlier[1].matching_occurrences, 0);
        assert_eq!(earlier[1].reads.coverage.above_read_limit, 1);
        let (_, selected_headers) = catalog
            .count_capture_evidence(
                std::slice::from_ref(&run),
                Some(through),
                Filter::ReadGap {
                    gap: ReadGap::PrefixOnly,
                }
                .with_profile(Profile::UnprofiledFile),
                || false,
            )
            .unwrap();
        assert_eq!(selected_headers[0].matching_occurrences, 1);
        assert_eq!(selected_headers[0].matching_prefixes, 1);
        assert_eq!(
            selected_headers[0].profile_reads.unwrap().prefix_observed,
            1
        );

        let query = Query::new(FormatEvidence::Detected(Format::JsonObject), at, None)
            .unwrap()
            .with_profile(Some(Profile::Dotenv));
        let scoped = catalog
            .capture_format_impact(&run, query, Some(through), Some(1))
            .unwrap();
        let wire = serde_json::to_value(&scoped).unwrap();
        assert_eq!(wire["schema_version"], 3);
        assert_eq!(wire["targets"].as_array().unwrap().len(), 5);
        assert!(wire["targets"].as_array().unwrap()[1..]
            .iter()
            .all(|target| target["observation"].is_null()));
        let report = scoped.report().unwrap();
        assert_eq!(report.reference_coverage.declared, 5);
        assert_eq!(report.profile, Some(Profile::Dotenv));
        assert_eq!(report.workloads, [2]);
        assert_eq!(report.referenced_occurrences, 1);
        let earlier = catalog
            .capture_format_impact(&run, query, Some(0), Some(1))
            .unwrap();
        assert_eq!(earlier.report().unwrap().referenced_unobserved, 1);
        let counts = catalog
            .capture_format_impact_counts(
                &[vec![other, run.clone()]],
                query,
                Some(through),
                Some(1),
                || false,
            )
            .unwrap();
        assert_eq!(counts.pages[0].affected_indices, [1]);
        assert_eq!(counts.pages[0].referenced_occurrences, 1);

        use ds_domain::formats::sops_providers::{Provider, Providers};
        let provider = |kind| {
            let mut providers = Providers::default();
            providers.insert(kind);
            vec![providers]
        };
        let sops = Format::SopsDocument;
        let sealed =
            FormatSnapshot::with_credential_values(at, vec![(sops, Default::default())], None)
                .unwrap()
                .with_sops_providers(provider(Provider::Age))
                .unwrap();
        let mixed = sample(sops, Literal)
            .with_sops_providers(provider(Provider::AwsKms))
            .unwrap();
        observe(&catalog, 4, "sops-sealed", &sealed);
        observe(&catalog, 23, "sops-with-cleartext", &mixed);
        let format = FormatEvidence::Detected(sops);
        let literal = FormatEvidence::CredentialValue(Literal);
        let evidence = catalog
            .review_occurrence_request(
                &run,
                OccurrenceReviewRequest {
                    filter: Filter::Evidence { label: format },
                    count_matches: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(evidence.evidence_matches().unwrap().occurrences, 2);
        let archived = Page::decode(&serde_json::to_vec(&evidence).unwrap()).unwrap();
        let coverage = archived.credential_coverage(literal).unwrap();
        assert_eq!(coverage.page_counts.observed, 1);
        assert_eq!(coverage.page_counts.no_match, 0);
        assert_eq!(coverage.page_counts.unassessed, 1);

        let query = Query::with_labels(format, Some(literal), at, None).unwrap();
        let impact = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        assert_eq!(impact.report().unwrap().workloads, [24]);
        let previous = catalog
            .capture_format_impact(&run, query, Some(through), Some(1))
            .unwrap();
        assert!(previous.report().unwrap().workloads.is_empty());

        let query = Query::new(FormatEvidence::SopsProvider(Provider::Age), at, None).unwrap();
        let impact = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        let impact = Impact::decode(&impact.encode().unwrap()).unwrap();
        assert_eq!(impact.report().unwrap().workloads, [5]);
        let query = Query::new(FormatEvidence::SopsProvider(Provider::AwsKms), at, None).unwrap();
        let impact = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        assert_eq!(impact.report().unwrap().workloads, [24]);

        let archived_through = evidence.window.through;
        let properties = Format::JavaProperties;
        observe(
            &catalog,
            23,
            "properties-literal",
            &sample(properties, Literal),
        );
        observe(
            &catalog,
            4,
            "properties-ambiguous",
            &sample(
                properties,
                ds_domain::formats::CredentialValueKind::Unclassified,
            ),
        );
        let format = FormatEvidence::Detected(properties);
        let page = catalog
            .review_occurrence_request(
                &run,
                OccurrenceReviewRequest {
                    filter: Filter::Evidence { label: format },
                    count_matches: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let portable = Page::decode(&serde_json::to_vec(&page).unwrap()).unwrap();
        assert_eq!(portable.evidence_matches().unwrap().occurrences, 2);
        let coverage = portable.credential_coverage(literal).unwrap();
        assert_eq!(coverage.page_counts.observed, 1);
        assert_eq!(coverage.page_counts.unassessed, 1);
        let query = Query::with_labels(format, Some(literal), at, None).unwrap();
        let impact = catalog
            .capture_format_impact(&run, query, None, Some(1))
            .unwrap();
        assert_eq!(impact.report().unwrap().workloads, [24]);
        let previous = catalog
            .capture_format_impact(&run, query, Some(archived_through), Some(1))
            .unwrap();
        assert!(previous.report().unwrap().workloads.is_empty());
    }
}
