//! Local snapshot commands. Never accept graph JSON or values on the command line.
use ds_domain::{
    credential_reuse::{ReuseSnapshot, ReuseStore, MAX_SNAPSHOT_BYTES as MAX_REUSE_SNAPSHOT_BYTES},
    file_objects::FileObjectCapture,
    formats::{
        comparison::{self as format_comparison, Store as _},
        lineage::{
            self as format_lineage,
            aws_profiles::comparison::storage::{self as aws_profile_archive, Store as _},
            compose_comparison::{self, Store as _},
            systemd_comparison::{self, Store as _},
            FormatLineage, Store as _,
        },
        FormatSnapshot, FormatStore, MAX_SNAPSHOT_BYTES as MAX_FORMAT_SNAPSHOT_BYTES,
    },
    graph::{decode, ValidatedGraph, ValidationMode},
    identity_lineage::journal::{
        asset_history, asset_timeline,
        audit::{self, AuditJournal},
        occurrence_comparison, occurrence_snapshot, Journal,
    },
    identity_lineage::snapshot::{
        self as identity_snapshot,
        comparison::{
            self as comparison_snapshot,
            storage::{Store as _, StoredComparison},
            ComparisonSnapshot, WorkloadReferenceOrigin, MAX_IMPACT_LINKS, MAX_PAGES,
            MAX_WORKLOAD_REVIEWS,
        },
        IdentitySnapshot,
    },
    keepass::{
        KeepassComparison, KeepassComparisonStore, KeepassSnapshot, KeepassStore,
        MAX_COMPARISON_BYTES, MAX_SNAPSHOT_BYTES as MAX_KEEPASS_SNAPSHOT_BYTES,
    },
    kubernetes::comparison::{self as kube_comparison, Store as _},
    kubernetes::{self, Store as _},
    openpgp::{OpenPgpSnapshot, OpenPgpStore, MAX_SNAPSHOT_BYTES as MAX_OPENPGP_SNAPSHOT_BYTES},
    scan_lineage::{self, LineageStore, ScanLineage},
    ssh::{SshSnapshot, SshStore, MAX_SNAPSHOT_BYTES as MAX_SSH_SNAPSHOT_BYTES},
    x509::{
        comparison::{self as x509_comparison, Store as _},
        X509Snapshot, X509Store, MAX_SNAPSHOT_BYTES as MAX_X509_SNAPSHOT_BYTES,
    },
    RunId, ScanReport,
};
use ds_isolation::OfflineGuard;
use ds_sdk::{
    identity_impact::{
        AssertionInspection, ComparisonImpact, IdentityImpactPages, ImpactEvidence, PathInspection,
        VerifiedEvidence, WorkloadComparison, WorkloadFormatFilter,
    },
    Change, Direction, Filter, FormatEvidence, Session,
};
use ds_storage::graph::{
    identities::{IdentityViewContext, IdentityViewReader, WorkloadReferences},
    GraphStoragePort, SqliteGraphCatalog,
};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use ds_domain::snapshot::{Profile, Snapshot, SnapshotReader, DOMAIN, MAX_BYTES};
pub fn snapshot(report: &ScanReport, start: &str) -> Option<Snapshot> {
    let graph = ds_discovery::projection::snapshot(report, DOMAIN, start, &now()).ok()?;
    Snapshot::from_graph(ds_domain::coverage::Summary::from_scan(report)?, &graph)
}

fn read_snapshot_pipe(guard: &OfflineGuard) -> Option<ValidatedGraph> {
    let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
    Snapshot::decode(&bytes)?.graph().ok()
}

pub fn now() -> String {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339()
}

#[derive(Clone)]
pub struct Selection {
    dir: PathBuf,
    keys: PathBuf,
    domain: String,
    run: RunId,
}

impl Selection {
    pub fn watch_run(&self, pass: u32) -> Option<(Self, String)> {
        let id = format!("{}-{pass}", self.run.as_str());
        let mut selection = self.clone();
        selection.run = RunId::parse(&id)?;
        Some((selection, id))
    }

    pub fn directories(&self) -> (&Path, &Path) {
        (&self.dir, &self.keys)
    }

    pub fn is_synthetic(&self) -> bool {
        self.domain == DOMAIN
    }

    pub fn parse(args: &mut impl Iterator<Item = OsString>) -> Option<Self> {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        let run = RunId::parse(args.next()?.to_str()?)?;
        if !keys.is_absolute() || !dir.is_absolute() || domain.len() > 128 {
            return None;
        }
        Some(Self {
            dir,
            keys,
            domain,
            run,
        })
    }
    pub fn separate(&self, targets: &[PathBuf]) -> bool {
        let Ok(cwd) = std::env::current_dir() else {
            return false;
        };
        targets.iter().all(|target| {
            ds_discovery::normalize(target, &cwd).is_some_and(|p| {
                [&self.dir, &self.keys]
                    .iter()
                    .all(|d| !p.starts_with(d) && !d.starts_with(&p))
            })
        })
    }
    pub fn save_scan(
        &self,
        guard: &OfflineGuard,
        report: &ScanReport,
        start: &str,
        targets: &[PathBuf],
        scope: impl Into<ds_domain::coverage::ScanScope>,
        capture: Option<&FileObjectCapture>,
    ) -> Result<(), &'static str> {
        let g = ds_discovery::projection::snapshot(report, &self.domain, start, &now())
            .map_err(|_| "invalid_snapshot")?;
        let mut db = SqliteGraphCatalog::local(guard, &self.dir, &self.keys, &self.domain, true)
            .map_err(|_| "catalog_unavailable")?;
        let cwd = std::env::current_dir().map_err(|_| "invalid_scope")?;
        let mut roots = targets
            .iter()
            .map(|t| ds_discovery::normalize(t, &cwd).unwrap_or_else(|| t.clone()))
            .collect::<Vec<_>>();
        roots.sort();
        roots.dedup();
        db.record_scan_with_file_objects(&self.run, &g, report, &roots, scope, capture)
            .map_err(|e| match e {
                ds_storage::StorageError::Conflict => "snapshot_conflict",
                _ => "snapshot_write_failed",
            })
    }
    fn load(&self, guard: &OfflineGuard) -> Option<ValidatedGraph> {
        let db = read_catalog(guard, &self.dir, &self.keys, &self.domain)?;
        db.load_graph(&self.run).ok()?
    }
}

fn read_catalog(
    guard: &OfflineGuard,
    dir: &Path,
    keys: &Path,
    domain: &str,
) -> Option<SqliteGraphCatalog> {
    guard.restrict_catalog(dir, keys, false).ok()?;
    SqliteGraphCatalog::local(guard, dir, keys, domain, false).ok()
}

pub(super) fn check(mut args: impl Iterator<Item = OsString>) -> std::process::ExitCode {
    use std::{io::Write, process::ExitCode};

    let (Some(dir), Some(keys), Some(domain)) = (
        args.next().map(PathBuf::from),
        args.next().map(PathBuf::from),
        args.next().and_then(|value| value.into_string().ok()),
    ) else {
        return crate::error("invalid_catalog_check");
    };
    if args.next().is_some() {
        return crate::error("invalid_catalog_check");
    }
    let refused = |stage, reason, phase: Option<&str>| {
        let mut report = json!({"error":"catalog_check_failed","stage":stage,"reason":reason});
        if let Some(phase) = phase {
            report["phase"] = json!(phase);
        }
        let _ = writeln!(std::io::stderr().lock(), "{}", report);
        ExitCode::FAILURE
    };
    let Ok(guard) = OfflineGuard::enter() else {
        return refused("startup", "offline_guard_unavailable", None);
    };
    if let Err(scope) = guard.restrict_catalog_read_with_reason(&dir, &keys) {
        return refused(scope.stage(), scope.code(), None);
    }
    let Ok(catalog) = SqliteGraphCatalog::local(&guard, &dir, &keys, &domain, false) else {
        return refused("catalog_open", "catalog_unavailable", None);
    };
    let mut phase = "catalog_identity";
    if catalog
        .verify_with_phase(|current| phase = current)
        .is_err()
    {
        return refused("catalog_verification", "verification_failed", Some(phase));
    }
    let report = json!({"schema_version":1,"verified":true,"confinement":"active"});
    crate::output_line(format_args!("{report}"), 0)
}

#[derive(Default)]
struct IdentityViewOptions {
    through: Option<i64>,
    after: Option<i64>,
    with_references: bool,
    references_through: Option<i64>,
    with_reviews: bool,
    reviews_through: Option<i64>,
    formats: Option<Option<i64>>,
    verified_formats: Option<Option<i64>>,
}

impl IdentityViewOptions {
    fn flag(&mut self, word: &str, args: &mut impl Iterator<Item = OsString>) -> Option<()> {
        match word {
            "--through" if self.through.is_none() => {
                self.through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--after" if self.after.is_none() => {
                self.after = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--with-references" if !self.with_references => self.with_references = true,
            "--references-through" if self.references_through.is_none() => {
                self.references_through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--with-reviews" if !self.with_reviews => self.with_reviews = true,
            "--reviews-through" if self.reviews_through.is_none() => {
                self.reviews_through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--with-format-evidence" if self.formats.is_none() => self.formats = Some(None),
            "--formats-through" if self.formats.is_none() => {
                self.formats = Some(Some(args.next()?.to_str()?.parse().ok()?))
            }
            "--with-verified-formats" if self.verified_formats.is_none() => {
                self.verified_formats = Some(None)
            }
            "--verified-formats-through" if self.verified_formats.is_none() => {
                self.verified_formats = Some(Some(args.next()?.to_str()?.parse().ok()?))
            }
            _ => return None,
        }
        Some(())
    }

    fn references(&self) -> WorkloadReferences {
        if self.with_references || self.references_through.is_some() {
            WorkloadReferences::Through(self.references_through)
        } else {
            WorkloadReferences::Omit
        }
    }

    fn includes_reviews(&self) -> bool {
        self.with_reviews || self.reviews_through.is_some()
    }

    fn reader<'a>(
        &self,
        catalog: &'a SqliteGraphCatalog,
        asset: u32,
    ) -> Option<IdentityViewReader<'a>> {
        let mut reader = catalog
            .identity_views(asset, self.through, self.references())
            .ok()?;
        if self.includes_reviews() {
            reader = reader.with_reviews(self.reviews_through).ok()?;
        }
        if let Some(through) = self.formats {
            reader = reader.with_format_evidence(through).ok()?;
        }
        if let Some(through) = self.verified_formats {
            reader = reader.with_verified_formats(through).ok()?;
        }
        Some(reader)
    }
}

fn endpoint_impact(
    reader: &IdentityViewReader<'_>,
    at: &str,
    root: &str,
) -> Option<(IdentityViewContext, ImpactEvidence)> {
    let (mut context, mut impact) = {
        let first = reader.page(at, 0).ok()?;
        let impact = IdentityImpactPages::new(&first.graph, root)?;
        (first.context, impact)
    };
    for _ in 1..MAX_PAGES {
        let Some(after) = context.next_after() else {
            break;
        };
        let next = reader.page(at, after).ok()?;
        if !impact.push(&next.graph)? {
            break;
        }
        context.append_page(next.context).ok()?;
    }
    Some((context, impact.finish()))
}

fn endpoint_snapshots(reader: &IdentityViewReader<'_>, at: &str) -> Option<Vec<IdentitySnapshot>> {
    let mut pages = Vec::new();
    let mut links = 0;
    let mut cursor = Some(0);
    for _ in 0..MAX_PAGES {
        let Some(after) = cursor else { break };
        let page = reader.snapshot(at, after).ok()?;
        links += page.impact_links();
        if links > MAX_IMPACT_LINKS {
            break;
        }
        cursor = page.context().next_after;
        pages.push(page);
    }
    Some(pages)
}

fn compare_identity_impact(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
    export: bool,
) -> Option<Value> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    let asset = args.next()?.to_str()?.parse().ok()?;
    let start = args.next()?.into_string().ok()?;
    let end = args.next()?.into_string().ok()?;
    let mut options = IdentityViewOptions::default();
    let mut verified_evidence = None;
    let mut observed_by_effective_time = false;
    let mut workloads_after = None;
    let mut workload_pairs = Vec::new();
    let mut membership_decisions = false;
    while let Some(word) = args.next() {
        match word.to_str()? {
            "--verified-evidence" if !export && verified_evidence.is_none() => {
                verified_evidence = Some(VerifiedEvidence::new(FormatEvidence::from_label(
                    args.next()?.to_str()?,
                )?));
            }
            "--second-label" if !export => {
                verified_evidence = Some(
                    verified_evidence?
                        .with_second(FormatEvidence::from_label(args.next()?.to_str()?)?)?,
                );
            }
            "--observed-by-effective-time" if !export && !observed_by_effective_time => {
                observed_by_effective_time = true;
            }
            "--workloads-after" if !export && workloads_after.is_none() => {
                workloads_after = Some(args.next()?.into_string().ok()?);
            }
            "--with-membership-decisions" if !membership_decisions && export => {
                membership_decisions = true;
            }
            "--review-workload-pair" if export && workload_pairs.len() < MAX_WORKLOAD_REVIEWS => {
                let before = WorkloadReferenceOrigin::from_reference_id(args.next()?.to_str()?)?;
                let after = WorkloadReferenceOrigin::from_reference_id(args.next()?.to_str()?)?;
                let observed = ds_domain::graph::timestamp(args.next()?.to_str()?)
                    .ok()?
                    .timestamp_nanos_opt()?;
                workload_pairs.push((before, after, observed));
            }
            word => options.flag(word, args)?,
        }
    }
    let timestamp = ds_domain::graph::timestamp;
    if options.after.is_some()
        || (!export && options.verified_formats.is_some() && verified_evidence.is_none())
        || (workloads_after.is_some() && verified_evidence.is_none())
        || (observed_by_effective_time && verified_evidence.is_none())
        || timestamp(&start).ok()? >= timestamp(&end).ok()?
    {
        return None;
    }
    let build_snapshot = export || verified_evidence.is_some();
    if build_snapshot && (domain != DOMAIN || options.includes_reviews()) {
        return None;
    }
    if export {
        guard.require_snapshot_output().ok()?;
    }
    if verified_evidence.is_some() {
        options.verified_formats.get_or_insert(None);
    }
    let catalog = read_catalog(guard, &dir, &keys, &domain)?;
    let synthetic = matches!(options.references(), WorkloadReferences::Through(_));
    if !synthetic && !workload_pairs.is_empty() {
        return None;
    }
    let reader = options.reader(&catalog, asset)?;
    if build_snapshot {
        let before = endpoint_snapshots(&reader, &start)?;
        let after = endpoint_snapshots(&reader, &end)?;
        let reviews = workload_pairs
            .into_iter()
            .map(|(before, after, date)| reader.review_workload_pair(before, after, date))
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let snapshot = ComparisonSnapshot::with_workload_reviews(before, after, reviews)?;
        let snapshot = if membership_decisions {
            reader.bind_comparison_decisions(snapshot).ok()?
        } else {
            snapshot
        };
        return match verified_evidence {
            Some(selection) => {
                let selection = if observed_by_effective_time {
                    selection.observed_by_effective_time()
                } else {
                    selection
                };
                let comparison = WorkloadComparison::with_filter(
                    &snapshot,
                    Some(WorkloadFormatFilter::VerifiedSelection(selection)),
                )?;
                Some(json!(ds_sdk::Response {
                    schema_version: ds_sdk::CONTRACT_VERSION,
                    synthetic: true,
                    result: comparison.page(workloads_after.as_deref())?,
                }))
            }
            None => serde_json::to_value(snapshot).ok(),
        };
    }
    let root = format!("asset.{asset}");
    let (before, old) = endpoint_impact(&reader, &start, &root)?;
    let (after, new) = endpoint_impact(&reader, &end, &root)?;
    drop(reader);
    let more = before.next_after().is_some() || after.next_after().is_some();
    let (changes, assertion_changes) = old.compare(&new, more).map_or((None, None), |comparison| {
        (Some(comparison.nodes), Some(comparison.assertions))
    });
    let mut result = json!({
        "start": start,
        "end": end,
        "before": {"identity_view": before, "impact": old.impact()},
        "after": {"identity_view": after, "impact": new.impact()},
        "changes": changes,
        "assertion_changes": assertion_changes,
        "comparison_complete": changes.is_some()
    });
    if options.includes_reviews() {
        result.as_object_mut()?.insert(
            "review_changes".into(),
            json!(before.changed_reviews(&after)),
        );
    }
    if options.formats.is_some() {
        result.as_object_mut()?.insert(
            "format_evidence".into(),
            json!(before.format_changes(&after)?),
        );
    }
    Some(json!({
        "schema_version": ds_sdk::CONTRACT_VERSION,
        "synthetic": synthetic,
        "result": result
    }))
}

fn verified_selection(
    label: FormatEvidence,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<(VerifiedEvidence, Option<String>)> {
    let mut selection = VerifiedEvidence::new(label);
    let mut observed_by_effective_time = false;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--second-label" => {
                selection =
                    selection.with_second(FormatEvidence::from_label(args.next()?.to_str()?)?)?;
            }
            "--observed-by-effective-time" if !observed_by_effective_time => {
                selection = selection.observed_by_effective_time();
                observed_by_effective_time = true;
            }
            cursor if !cursor.starts_with("--") => {
                return Some((selection, Some(flag.into_string().ok()?)));
            }
            _ => return None,
        }
    }
    Some((selection, None))
}

fn catalog_triage(
    guard: &OfflineGuard,
    cmd: &str,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_domain::snapshot::Profile;
    use ds_domain::triage::{Cursor, LocalMetadataPage, Page, MAX_BYTES};
    use ds_storage::graph::triage::Filter;

    let response = |result, synthetic| {
        json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic,
            result,
        })
    };
    if cmd == "from-triage-snapshot" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let (page, synthetic) = Page::decode_snapshot(&bytes)?;
        return Some(response(page, synthetic));
    }

    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    let at = args.next()?.into_string().ok()?;
    let mut filter = Filter::default();
    while let Some(flag) = args.next() {
        let value = args.next()?;
        let value = value.to_str()?;
        match flag.to_str()? {
            "--scans-through" if filter.scans_through.is_none() => {
                filter.scans_through = Some(value.parse().ok()?)
            }
            "--identities-through" if filter.identities_through.is_none() => {
                filter.identities_through = Some(value.parse().ok()?)
            }
            "--reviews-through" if filter.reviews_through.is_none() => {
                filter.reviews_through = Some(value.parse().ok()?)
            }
            "--profile" if filter.profile.is_none() => {
                filter.profile = Some(Profile::parse(value)?);
            }
            "--after" if filter.after.is_none() => {
                let (scan, position) = value.split_once(':')?;
                filter.after = Some(Cursor {
                    scan: scan.parse().ok()?,
                    position: position.parse().ok()?,
                });
            }
            _ => return None,
        }
    }
    let export = cmd == "triage-snapshot";
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let page = read_catalog(guard, &dir, &keys, &domain)?
        .triage(&at, filter)
        .ok()?;
    if export {
        return if domain == DOMAIN {
            serde_json::to_value(page).ok()
        } else {
            serde_json::to_value(LocalMetadataPage::new(page)?).ok()
        };
    }
    Some(response(page, domain == DOMAIN))
}

#[derive(Default)]
pub(crate) struct ReferenceDateArgs {
    pub(crate) effective: Option<[String; 2]>,
    pub(crate) known_at: Option<String>,
}

impl ReferenceDateArgs {
    pub(crate) fn flag(
        &mut self,
        flag: &str,
        args: &mut impl Iterator<Item = OsString>,
    ) -> Option<bool> {
        match flag {
            "--reference-times" if self.effective.is_none() => {
                self.effective = Some([
                    args.next()?.into_string().ok()?,
                    args.next()?.into_string().ok()?,
                ]);
            }
            "--references-known-at" if self.known_at.is_none() => {
                self.known_at = Some(args.next()?.into_string().ok()?);
            }
            "--reference-times" | "--references-known-at" => return None,
            _ => return Some(false),
        }
        Some(true)
    }

    fn requested(&self) -> bool {
        self.effective.is_some() || self.known_at.is_some()
    }
}

fn verified_reconciliation(
    guard: &OfflineGuard,
    cmd: &str,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_domain::{
        formats::reconciliation::{
            CredentialFilter, CredentialTransition, EvidenceStatus, LocationStatus, Page, MAX_BYTES,
        },
        snapshot::Profile,
    };
    use ds_storage::graph::reconcile::VerifiedFilter;

    let response = |page: Page, dates: ReferenceDateArgs| {
        let view = match dates.effective {
            Some([first, second]) => page.view_at_reference_times(page.reference_times(
                &first,
                &second,
                dates.known_at.as_deref(),
            )?)?,
            None if dates.known_at.is_none() => page.view(),
            None => return None,
        };
        Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: view,
        }))
    };
    let mut dates = ReferenceDateArgs::default();
    if cmd == "from-reconcile-formats" {
        while let Some(flag) = args.next() {
            if !dates.flag(flag.to_str()?, args)? {
                return None;
            }
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        return response(Page::decode(&bytes)?, dates);
    }

    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    if args.next()? != DOMAIN {
        return None;
    }
    let first = RunId::parse(args.next()?.to_str()?)?;
    let second = RunId::parse(args.next()?.to_str()?)?;
    let mut options = VerifiedFilter::default();
    let (mut credential_rule, mut credential_transition) = (None, None);
    while let Some(flag) = args.next() {
        let flag = flag.to_str()?;
        if dates.flag(flag, args)? {
            continue;
        }
        if flag == "--by-file-object" && !options.by_file_object {
            options.by_file_object = true;
            continue;
        }
        if flag == "--moved-only" && !options.moved_only {
            options.moved_only = true;
            continue;
        }
        if flag == "--with-references" && options.references.is_none() {
            options.references = Some(None);
            continue;
        }
        let value = args.next()?;
        let value = value.to_str()?;
        match flag {
            "--after" if options.after.is_none() => options.after = Some(value.parse().ok()?),
            "--through" if options.through.is_none() => options.through = Some(value.parse().ok()?),
            "--references-through" if options.references.is_none() => {
                options.references = Some(Some(value.parse().ok()?));
            }
            "--profile" if options.filter.profile.is_none() => {
                options.filter.profile = Some(Profile::parse(value)?);
            }
            "--status" if options.filter.status.is_none() => {
                options.filter.status = Some(LocationStatus::parse(value)?);
            }
            "--format-status" if options.filter.evidence.is_none() => {
                options.filter.evidence = Some(EvidenceStatus::parse(value)?);
            }
            "--credential-rule" if credential_rule.is_none() => {
                credential_rule = Some(FormatEvidence::from_label(value)?);
            }
            "--credential-transition" if credential_transition.is_none() => {
                credential_transition = Some(CredentialTransition::parse(value)?);
            }
            _ => return None,
        }
    }
    if let Some(label) = credential_rule {
        options.filter.credential = Some(CredentialFilter::new(label, credential_transition)?);
    } else if credential_transition.is_some() {
        return None;
    }
    let export = cmd == "reconcile-formats-snapshot";
    if dates.requested() && (export || options.references.is_none()) {
        return None;
    }
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let page = read_catalog(guard, &dir, &keys, DOMAIN)?
        .reconcile_formats(&first, &second, options)
        .ok()?;
    if export {
        return serde_json::to_value(page).ok();
    }
    response(page, dates)
}

fn export_identity_snapshot(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    let asset = args.next()?.to_str()?.parse().ok()?;
    let at = args.next()?.into_string().ok()?;
    let mut options = IdentityViewOptions::default();
    while let Some(word) = args.next() {
        options.flag(word.to_str()?, args)?;
    }
    if domain != DOMAIN || options.includes_reviews() {
        return None;
    }
    guard.require_snapshot_output().ok()?;
    let catalog = read_catalog(guard, &dir, &keys, &domain)?;
    let reader = options.reader(&catalog, asset)?;
    serde_json::to_value(reader.snapshot(&at, options.after.unwrap_or(0)).ok()?).ok()
}

fn export_occurrence_snapshot(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
    compare: bool,
) -> Option<Value> {
    let selection = Selection::parse(args)?;
    let occurrence = args.next()?.into_string().ok()?;
    let at = args.next()?.into_string().ok()?;
    let later = if compare {
        Some(args.next()?.into_string().ok()?)
    } else {
        None
    };
    let (through, after) = identity_cursors(args)?;
    if selection.domain != DOMAIN {
        return None;
    }
    guard.require_snapshot_output().ok()?;
    let catalog = read_catalog(guard, &selection.dir, &selection.keys, DOMAIN)?;
    if let Some(later) = later {
        let comparison = catalog
            .occurrence_comparison(&selection.run, &occurrence, &at, &later, through, after)
            .ok()?;
        serde_json::to_value(comparison).ok()
    } else {
        let snapshot = catalog
            .occurrence_snapshot(&selection.run, &occurrence, &at, through, after)
            .ok()?;
        serde_json::to_value(snapshot).ok()
    }
}

fn export_identity_journal(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    if args.next()? != DOMAIN {
        return None;
    }
    let (through, after) = identity_cursors(args)?;
    let query = audit::Query {
        schema_version: 1,
        through,
        after,
    };
    if !query.valid() {
        return None;
    }
    guard.require_snapshot_output().ok()?;
    let catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
    serde_json::to_value(catalog.audit_page(query).ok()?).ok()
}

fn export_asset_history(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    if args.next()? != DOMAIN {
        return None;
    }
    let asset = args.next()?.to_str()?.parse().ok()?;
    let (through, after) = identity_cursors(args)?;
    let query = asset_history::Query {
        schema_version: 1,
        asset,
        through,
        after,
    };
    if !query.valid() {
        return None;
    }
    guard.require_snapshot_output().ok()?;
    let catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
    serde_json::to_value(catalog.asset_history(query).ok()?).ok()
}

fn export_asset_timeline(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<Value> {
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    if args.next()? != DOMAIN {
        return None;
    }
    let asset = args.next()?.to_str()?.parse().ok()?;
    let instant = |arg: OsString| {
        ds_domain::graph::timestamp(arg.to_str()?)
            .ok()?
            .timestamp_nanos_opt()
    };
    let start_ns = instant(args.next()?)?;
    let end_ns = instant(args.next()?)?;
    let (mut through, mut after) = (None, None);
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--after" if after.is_none() => {
                let at = args.next()?;
                after = Some(asset_timeline::Cursor {
                    effective_ns: at.to_str()?.parse().ok().or_else(|| instant(at))?,
                    sequence: args.next()?.to_str()?.parse().ok()?,
                })
            }
            _ => return None,
        }
    }
    let query = asset_timeline::Query {
        schema_version: 1,
        asset,
        start_ns,
        end_ns,
        through,
        after,
    };
    if !query.valid() {
        return None;
    }
    guard.require_snapshot_output().ok()?;
    let catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
    serde_json::to_value(catalog.asset_timeline(query).ok()?).ok()
}

fn identity_cursors(args: &mut impl Iterator<Item = OsString>) -> Option<(Option<i64>, i64)> {
    let (mut through, mut after) = (None, None);
    while let Some(flag) = args.next() {
        let n = args.next()?.to_str()?.parse().ok()?;
        match flag.to_str()? {
            "--through" if through.is_none() => through = Some(n),
            "--after" if after.is_none() => after = Some(n),
            _ => return None,
        }
    }
    Some((through, after.unwrap_or(0)))
}

fn edit_catalog(
    guard: &OfflineGuard,
    dir: &Path,
    keys: &Path,
    domain: &str,
) -> Option<SqliteGraphCatalog> {
    guard.restrict_catalog(dir, keys, true).ok()?;
    SqliteGraphCatalog::edit_existing(guard, dir, keys, domain).ok()
}

fn certificate_expiry_args(mut args: impl Iterator<Item = OsString>) -> Option<(String, u16)> {
    let evaluated_at = args.next()?.into_string().ok()?;
    let days = match args.next() {
        None => ds_sdk::x509_workloads::expiry::DEFAULT_WARNING_DAYS,
        Some(flag) if flag == "--within-days" => args.next()?.to_str()?.parse().ok()?,
        _ => return None,
    };
    args.next().is_none().then_some((evaluated_at, days))
}

pub fn query(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    if cmd == "from-capture-comparison" {
        use ds_sdk::capture_comparison::{Page, MAX_BYTES};
        if args.next().is_some() {
            return None;
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        return Some(json!({"schema_version":1,"page":Page::decode(&bytes)?}));
    }
    if cmd == "declare-identity-format" {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        let event = args.next()?.to_str()?.parse().ok()?;
        let prior = args.next()?.to_str()?.parse().ok()?;
        let effective = args.next()?;
        let selected = args.next()?;
        let source = if selected == "--clear" {
            None
        } else {
            Some((
                RunId::parse(selected.to_str()?)?,
                args.next()?.to_str()?.parse().ok()?,
            ))
        };
        if args.next().is_some() {
            return None;
        }
        let mut catalog = edit_catalog(guard, &dir, &keys, &domain)?;
        let sequence = catalog
            .declare_identity_format(
                event,
                prior,
                effective.to_str()?,
                source.as_ref().map(|(run, position)| (run, *position)),
            )
            .ok()?;
        return Some(crate::verified_format::catalog_provenance(
            json!({"sequence":sequence}),
            &domain,
        ));
    }
    if matches!(
        cmd,
        "synthetic-formats-between" | "compare-format-snapshots" | "from-format-comparison"
    ) {
        return compare_formats(guard, cmd, args);
    }
    if cmd == "compare-aws-profile-lineages" {
        use ds_domain::formats::lineage::aws_profiles::comparison::{Comparison, MAX_BYTES};
        if args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        return serde_json::to_value(Comparison::from_records(&bytes)?).ok();
    }
    if matches!(
        cmd,
        "compare-systemd-lineages" | "from-systemd-lineage-comparison"
    ) {
        use systemd_comparison::{Comparison, MAX_BYTES};
        let query = args.next()?;
        let query = query.to_str()?;
        if args.next().is_some() {
            return None;
        }
        let compose = cmd == "compare-systemd-lineages";
        match (compose, query) {
            (_, "changes") => {}
            (true, "snapshot") | (false, "earlier" | "later") => {
                guard.require_snapshot_output().ok()?
            }
            _ => return None,
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let pair = if compose {
            Comparison::from_records(&bytes)
        } else {
            Comparison::decode(&bytes)
        }?;
        return match query {
            "snapshot" => serde_json::to_value(pair).ok(),
            "earlier" => serde_json::to_value(pair.endpoints()[0]).ok(),
            "later" => serde_json::to_value(pair.endpoints()[1]).ok(),
            _ => Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: pair.report()?,
            })),
        };
    }
    if matches!(
        cmd,
        "compare-compose-lineages" | "from-compose-lineage-comparison"
    ) {
        let query = args.next()?;
        let query = query.to_str()?;
        if args.next().is_some() {
            return None;
        }
        let compose = cmd == "compare-compose-lineages";
        match (compose, query) {
            (_, "changes") => {}
            (true, "snapshot") | (false, "earlier" | "later") => {
                guard.require_snapshot_output().ok()?
            }
            _ => return None,
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(compose_comparison::MAX_BYTES)?;
        let pair = if compose {
            compose_comparison::Comparison::from_records(&bytes)
        } else {
            compose_comparison::Comparison::decode(&bytes)
        }?;
        return match query {
            "snapshot" => serde_json::to_value(pair).ok(),
            "earlier" => serde_json::to_value(pair.endpoints()[0]).ok(),
            "later" => serde_json::to_value(pair.endpoints()[1]).ok(),
            _ => Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: pair.report()?,
            })),
        };
    }
    if matches!(
        cmd,
        "compare-networkmanager-lineages" | "from-networkmanager-lineage-comparison"
    ) {
        use ds_domain::formats::lineage::networkmanager_comparison::{Comparison, MAX_BYTES};

        let query = args.next()?;
        let query = query.to_str()?;
        if args.next().is_some() {
            return None;
        }
        let construct = cmd == "compare-networkmanager-lineages";
        match (construct, query) {
            (_, "changes") => {}
            (true, "snapshot") | (false, "earlier" | "later") => {
                guard.require_snapshot_output().ok()?
            }
            _ => return None,
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let pair = if construct {
            Comparison::from_records(&bytes)
        } else {
            Comparison::decode(&bytes)
        }?;
        return match query {
            "snapshot" => serde_json::to_value(pair).ok(),
            "earlier" => serde_json::to_value(pair.endpoints()[0]).ok(),
            "later" => serde_json::to_value(pair.endpoints()[1]).ok(),
            _ => Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: pair.report()?,
            })),
        };
    }
    if cmd == "synthetic-compose-lineage" {
        use ds_discovery::formats::{
            project_compose_with_options, ComposeBuildCapture, ComposeOptions, MAX_INPUT,
        };
        let at = args.next()?.into_string().ok()?;
        ds_domain::graph::timestamp(&at).ok()?;
        let cwd = std::env::current_dir().ok()?;
        let mut builds = ComposeBuildCapture::None;
        let mut environment = false;
        let mut configs = false;
        let manifest = loop {
            let arg = args.next()?;
            match arg.to_str() {
                Some("--include-build-files") if builds == ComposeBuildCapture::None => {
                    builds = ComposeBuildCapture::Recipe;
                }
                Some("--include-secret-mounts") if builds == ComposeBuildCapture::None => {
                    builds = ComposeBuildCapture::Mounts;
                }
                Some("--include-environment-files") if !environment => environment = true,
                Some("--include-configs") if !configs => configs = true,
                Some(
                    "--include-build-files"
                    | "--include-secret-mounts"
                    | "--include-environment-files"
                    | "--include-configs",
                ) => return None,
                _ => break arg,
            }
        };
        let manifest = ds_discovery::normalize(Path::new(&manifest), &cwd)?;
        if args.next()? != "--" {
            return None;
        }
        let mut paths = vec![manifest];
        for arg in args {
            if paths.len() == ds_domain::formats::MAX_SAMPLES {
                return None;
            }
            paths.push(ds_discovery::normalize(Path::new(&arg), &cwd)?);
        }
        guard.require_snapshot_output().ok()?;
        let files = guard.restrict_to_local_files(&paths, MAX_INPUT).ok()?;
        let lineage = project_compose_with_options(
            files,
            &at,
            ComposeOptions {
                build_capture: builds,
                include_environment: environment,
                include_configs: configs,
            },
        )?;
        return serde_json::to_value(lineage).ok();
    }
    if matches!(
        cmd,
        "synthetic-npm-lineage"
            | "synthetic-kubeconfig-lineage"
            | "synthetic-maven-lineage"
            | "synthetic-pip-tls-lineage"
            | "synthetic-java-tls-lineage"
            | "synthetic-ssh-config-lineage"
            | "synthetic-aws-profile-lineage"
            | "synthetic-gnupg-lineage"
            | "synthetic-gradle-lineage"
            | "synthetic-cargo-registry-lineage"
            | "synthetic-git-credential-lineage"
            | "synthetic-ansible-vault-lineage"
            | "synthetic-apache-auth-lineage"
            | "synthetic-apache-tls-lineage"
            | "synthetic-nginx-tls-lineage"
            | "synthetic-openvpn-lineage"
            | "synthetic-networkmanager-lineage"
            | "synthetic-postgres-tls-lineage"
            | "synthetic-postgres-service-lineage"
            | "synthetic-google-external-account-lineage"
    ) {
        use ds_discovery::formats::{
            project_ansible_vault_lineage, project_apache_auth_lineage, project_apache_tls_lineage,
            project_aws_profile_lineage, project_cargo_registry_lineage,
            project_git_credential_lineage, project_gnupg_lineage,
            project_google_external_account_lineage, project_gradle_lineage,
            project_java_tls_lineage, project_kubeconfig_lineage, project_maven_lineage,
            project_networkmanager_lineage, project_nginx_tls_lineage,
            project_npm_registry_lineage, project_openvpn_lineage, project_pip_tls_lineage,
            project_postgres_service_lineage, project_postgres_tls_lineage,
            project_ssh_config_lineage, MAX_INPUT,
        };

        let at = args.next()?.into_string().ok()?;
        ds_domain::graph::timestamp(&at).ok()?;
        let cwd = std::env::current_dir().ok()?;
        let first = args.next()?;
        let has_context = (cmd == "synthetic-gnupg-lineage" && first == "--home")
            || (first == "--base"
                && matches!(
                    cmd,
                    "synthetic-npm-lineage"
                        | "synthetic-maven-lineage"
                        | "synthetic-pip-tls-lineage"
                        | "synthetic-java-tls-lineage"
                        | "synthetic-gradle-lineage"
                        | "synthetic-git-credential-lineage"
                        | "synthetic-ansible-vault-lineage"
                        | "synthetic-apache-auth-lineage"
                        | "synthetic-apache-tls-lineage"
                        | "synthetic-nginx-tls-lineage"
                        | "synthetic-openvpn-lineage"
                        | "synthetic-postgres-tls-lineage"
                        | "synthetic-postgres-service-lineage"
                        | "synthetic-google-external-account-lineage"
                        | "synthetic-ssh-config-lineage"
                ));
        let (base, config) = if has_context {
            let directory = PathBuf::from(args.next()?);
            if !directory.is_absolute() {
                return None;
            }
            (
                Some(ds_discovery::normalize(&directory, &cwd)?),
                args.next()?,
            )
        } else {
            (None, first)
        };
        if args.next()? != "--" {
            return None;
        }
        let mut paths = vec![ds_discovery::normalize(Path::new(&config), &cwd)?];
        for arg in args {
            if paths.len() == ds_domain::formats::MAX_SAMPLES {
                return None;
            }
            paths.push(ds_discovery::normalize(Path::new(&arg), &cwd)?);
        }
        guard.require_snapshot_output().ok()?;
        let config_limit = match cmd {
            "synthetic-apache-tls-lineage" => ds_domain::formats::MAX_APACHE_TLS_CONFIG_BYTES,
            "synthetic-postgres-tls-lineage" => ds_domain::formats::MAX_POSTGRES_TLS_CONFIG_BYTES,
            "synthetic-nginx-tls-lineage" => ds_domain::formats::MAX_NGINX_TLS_CONFIG_BYTES,
            "synthetic-openvpn-lineage" => ds_domain::formats::MAX_OPENVPN_CONFIG_BYTES,
            _ => MAX_INPUT,
        };
        let files = guard
            .restrict_to_local_files_with_limits(&paths, |position| {
                ds_domain::formats::lineage_file_limit(config_limit, position)
            })
            .ok()?;
        let lineage = match cmd {
            "synthetic-npm-lineage" => project_npm_registry_lineage(files, &at, base.as_deref()),
            "synthetic-maven-lineage" => project_maven_lineage(files, &at, base.as_deref()),
            "synthetic-pip-tls-lineage" => project_pip_tls_lineage(files, &at, base.as_deref()),
            "synthetic-java-tls-lineage" => project_java_tls_lineage(files, &at, base.as_deref()),
            "synthetic-ssh-config-lineage" => {
                project_ssh_config_lineage(files, &at, base.as_deref())
            }
            "synthetic-kubeconfig-lineage" => project_kubeconfig_lineage(files, &at),
            "synthetic-aws-profile-lineage" => project_aws_profile_lineage(files, &at),
            "synthetic-gnupg-lineage" => project_gnupg_lineage(files, &at, base.as_deref()),
            "synthetic-gradle-lineage" => project_gradle_lineage(files, &at, base.as_deref()),
            "synthetic-cargo-registry-lineage" => project_cargo_registry_lineage(files, &at),
            "synthetic-git-credential-lineage" => {
                project_git_credential_lineage(files, &at, base.as_deref())
            }
            "synthetic-ansible-vault-lineage" => {
                project_ansible_vault_lineage(files, base.as_deref(), &at)
            }
            "synthetic-apache-auth-lineage" => {
                project_apache_auth_lineage(files, &at, base.as_deref())
            }
            "synthetic-apache-tls-lineage" => {
                project_apache_tls_lineage(files, &at, base.as_deref())
            }
            "synthetic-nginx-tls-lineage" => project_nginx_tls_lineage(files, &at, base.as_deref()),
            "synthetic-openvpn-lineage" => project_openvpn_lineage(files, &at, base.as_deref()),
            "synthetic-networkmanager-lineage" => project_networkmanager_lineage(files, &at),
            "synthetic-postgres-tls-lineage" => {
                project_postgres_tls_lineage(files, &at, base.as_deref())
            }
            "synthetic-postgres-service-lineage" => {
                project_postgres_service_lineage(files, &at, base.as_deref())
            }
            "synthetic-google-external-account-lineage" => {
                project_google_external_account_lineage(files, &at, base.as_deref())
            }
            _ => return None,
        }?;
        return serde_json::to_value(lineage).ok();
    }
    if cmd == "synthetic-systemd-lineage" {
        use ds_discovery::formats::{project_systemd_lineage, MAX_INPUT};
        let at = args.next()?.into_string().ok()?;
        ds_domain::graph::timestamp(&at).ok()?;
        let mut args = args.peekable();
        let mut match_credential_ids = false;
        let mut include_environment_files = false;
        loop {
            match args.peek().and_then(|arg| arg.to_str()) {
                Some("--match-credential-ids") if !match_credential_ids => {
                    match_credential_ids = true;
                }
                Some("--include-environment-files") if !include_environment_files => {
                    include_environment_files = true;
                }
                Some("--match-credential-ids" | "--include-environment-files") => return None,
                _ => break,
            }
            args.next();
        }
        let cwd = std::env::current_dir().ok()?;
        let mut paths = Vec::new();
        let mut service_count = None;
        for arg in args {
            if arg == "--" {
                if service_count.is_some()
                    || !(1..=format_lineage::MAX_SYSTEMD_SERVICES).contains(&paths.len())
                {
                    return None;
                }
                service_count = Some(paths.len());
            } else {
                if paths.len() == ds_domain::formats::MAX_SAMPLES {
                    return None;
                }
                paths.push(ds_discovery::normalize(Path::new(&arg), &cwd)?);
            }
        }
        let service_count = service_count?;
        guard.require_snapshot_output().ok()?;
        let files = guard.restrict_to_local_files(&paths, MAX_INPUT).ok()?;
        return serde_json::to_value(project_systemd_lineage(
            files,
            &at,
            service_count,
            match_credential_ids,
            include_environment_files,
        )?)
        .ok();
    }
    if matches!(cmd, "synthetic-format-files" | "synthetic-format-tree") {
        use ds_discovery::formats::{project_synthetic_batch_files_with_registry, MAX_INPUT};
        let at = args.next()?;
        let at = at.to_str()?;
        ds_domain::graph::timestamp(at).ok()?;
        let mut include_profiles = false;
        let mut registry = None;
        let mut include_headers = false;
        let mut skip_unsupported = false;
        let mut after_sample = None;
        let mut max_entries = None;
        loop {
            match args.next()?.to_str()? {
                "--" => break,
                "--with-profiles" if !include_profiles => include_profiles = true,
                "--profile-registry" if registry.is_none() => {
                    registry = Some(super::parse_profile_registry(&args.next()?)?);
                }
                "--with-headers" if !include_headers && cmd == "synthetic-format-tree" => {
                    include_headers = true
                }
                "--skip-unsupported" if !skip_unsupported && cmd == "synthetic-format-tree" => {
                    skip_unsupported = true
                }
                "--after-sample" if after_sample.is_none() && cmd == "synthetic-format-tree" => {
                    let raw = args.next()?;
                    let raw = raw.to_str()?;
                    let offset: u16 = raw.parse().ok()?;
                    if raw != offset.to_string() {
                        return None;
                    }
                    after_sample = Some(offset);
                }
                "--max-entries" if max_entries.is_none() && cmd == "synthetic-format-tree" => {
                    let raw = args.next()?;
                    let raw = raw.to_str()?;
                    let limit: u16 = raw.parse().ok()?;
                    if raw != limit.to_string() {
                        return None;
                    }
                    max_entries = Some(limit);
                }
                _ => return None,
            }
        }
        let cwd = std::env::current_dir().ok()?;
        let files = if cmd == "synthetic-format-tree" {
            let path = ds_discovery::normalize(Path::new(&args.next()?), &cwd)?;
            if args.next().is_some() {
                return None;
            }
            guard
                .restrict_to_local_tree_with_options(
                    &path,
                    MAX_INPUT,
                    ds_isolation::LocalTreeOptions {
                        include_prefixes: include_headers,
                        after_sample,
                        skip_unsupported,
                        max_entries,
                    },
                )
                .ok()?
        } else {
            let paths = args
                .take(ds_domain::formats::MAX_SAMPLES + 1)
                .map(|path| ds_discovery::normalize(Path::new(&path), &cwd))
                .collect::<Option<Vec<_>>>()?;
            guard.restrict_to_local_files(&paths, MAX_INPUT).ok()?
        };
        let registry = registry.or_else(|| include_profiles.then(Default::default));
        return serde_json::to_value(project_synthetic_batch_files_with_registry(
            files, at, registry,
        )?)
        .ok();
    }
    if matches!(
        cmd,
        "assign"
            | "assign-move"
            | "identity-at"
            | "members"
            | "identity-events"
            | "compare-identities"
    ) {
        return identities(guard, cmd, args);
    }
    if matches!(cmd, "reviews" | "annotate" | "events") {
        return reviews(guard, cmd, args);
    }
    if matches!(cmd, "reuse-review" | "from-reuse-review") {
        return reuse_review(guard, cmd, args);
    }
    if matches!(
        cmd,
        "put-capture-format-impact-comparison" | "get-capture-format-impact-comparison"
    ) {
        use ds_domain::formats::occurrence_review::capture_impact::comparison::{
            storage::Store, Comparison, MAX_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if !selection.is_synthetic() || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-capture-format-impact-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_capture_impact_comparison(&selection.run, &comparison)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_capture_impact_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(cmd, "put-move-review" | "get-move-review") {
        use ds_domain::file_objects::move_review::{storage::Store, Review, MAX_BYTES};

        let selection = Selection::parse(&mut args)?;
        if !selection.is_synthetic() || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-move-review" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_move_review(&selection.run, &review).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_move_review(&selection.run).ok()??).ok();
    }
    if cmd == "export-workload-object-source" {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        if args.next()? != DOMAIN {
            return None;
        }
        let before = WorkloadReferenceOrigin::from_reference_id(args.next()?.to_str()?)?;
        let after = WorkloadReferenceOrigin::from_reference_id(args.next()?.to_str()?)?;
        let runs = [
            args.next()?.to_str()?.parse().ok()?,
            args.next()?.to_str()?.parse().ok()?,
        ];
        if args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .export_workload_object_source(before, after, runs)
                .ok()?,
        )
        .ok();
    }
    if matches!(cmd, "move-review" | "from-move-review") {
        use ds_domain::file_objects::move_review::{Review, MAX_BYTES};

        if cmd == "from-move-review" {
            if args.next().is_some() {
                return None;
            }
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: Review::decode(&bytes)?.report(),
            }));
        }
        let selection = Selection::parse(&mut args)?;
        let ordinal = |argument: OsString| {
            let occurrence = argument.to_str()?;
            let index: u32 = occurrence.strip_prefix("occ.")?.parse().ok()?;
            (occurrence == format!("occ.{index:05}")).then_some(index)
        };
        let origin = ordinal(args.next()?)?;
        let target = RunId::parse(args.next()?.to_str()?)?;
        let destination = ordinal(args.next()?)?;
        let (mut after, mut export) = (None, false);
        while let Some(flag) = args.next() {
            match flag.to_str()? {
                "--after" if after.is_none() => after = Some(args.next()?.to_str()?.parse().ok()?),
                "--snapshot" if !export => export = true,
                _ => return None,
            }
        }
        if export {
            if !selection.is_synthetic() {
                return None;
            }
            guard.require_snapshot_output().ok()?;
        }
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, &selection.domain)?;
        let review = catalog
            .review_move((&selection.run, origin), (&target, destination), after)
            .ok()?;
        if export {
            return serde_json::from_slice(&review.encode()?).ok();
        }
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: selection.is_synthetic(),
            result: review.report(),
        }));
    }
    if matches!(
        cmd,
        "reconcile-formats" | "reconcile-formats-snapshot" | "from-reconcile-formats"
    ) {
        return verified_reconciliation(guard, cmd, &mut args);
    }
    if matches!(
        cmd,
        "file-object-history" | "file-object-history-snapshot" | "from-file-object-history"
    ) {
        use ds_domain::file_objects::history::{LocalMetadataPage, Page, MAX_BYTES};

        if cmd == "from-file-object-history" {
            if args.next().is_some() {
                return None;
            }
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            let (page, synthetic) = Page::decode_snapshot(&bytes)?;
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic,
                result: page.view(),
            }));
        }
        let selection = Selection::parse(&mut args)?;
        let occurrence = args.next()?.into_string().ok()?;
        let ordinal: u32 = occurrence.strip_prefix("occ.")?.parse().ok()?;
        if occurrence != format!("occ.{ordinal:05}") {
            return None;
        }
        use ds_storage::graph::moves::HistoryOptions;

        let (mut identity_at, mut identity_through) = (None, None);
        let mut options = HistoryOptions::default();
        while let Some(flag) = args.next() {
            match flag.to_str()? {
                "--through" if options.through.is_none() => {
                    options.through = Some(args.next()?.to_str()?.parse().ok()?)
                }
                "--after" if options.after.is_none() => {
                    options.after = Some(args.next()?.to_str()?.parse().ok()?)
                }
                "--identity-at" if identity_at.is_none() => {
                    identity_at = Some(args.next()?.into_string().ok()?)
                }
                "--identity-through" if identity_through.is_none() => {
                    identity_through = Some(args.next()?.to_str()?.parse().ok()?);
                }
                "--with-format-evidence" if options.formats.is_none() => {
                    options.formats = Some(None)
                }
                "--formats-through" if options.formats.is_none() => {
                    options.formats = Some(Some(args.next()?.to_str()?.parse().ok()?))
                }
                "--with-verified-formats" if options.verified_formats.is_none() => {
                    options.verified_formats = Some(None)
                }
                "--verified-formats-through" if options.verified_formats.is_none() => {
                    options.verified_formats = Some(Some(args.next()?.to_str()?.parse().ok()?))
                }
                "--with-version-evidence" if !options.compare_versions => {
                    options.compare_versions = true;
                }
                _ => return None,
            }
        }
        if (identity_through.is_some() || options.formats.is_some()) && identity_at.is_none() {
            return None;
        }
        options.after = options.after.filter(|&cursor| cursor != 0);
        options.membership = identity_at.as_deref().map(|at| (at, identity_through));
        options.compare_versions |= !selection.is_synthetic();
        let export = cmd == "file-object-history-snapshot";
        if export {
            if !selection.is_synthetic()
                && (options.membership.is_some()
                    || options.formats.is_some()
                    || options.verified_formats.is_some())
            {
                return None;
            }
            guard.require_snapshot_output().ok()?;
        }
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, &selection.domain)?;
        let history = catalog
            .file_object_history_page(&selection.run, ordinal, options)
            .ok()?;
        if export {
            return if selection.is_synthetic() {
                serde_json::to_value(history).ok()
            } else {
                serde_json::to_value(LocalMetadataPage::new(history)?).ok()
            };
        }
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: selection.domain == DOMAIN,
            result: history.view(),
        }));
    }
    if cmd == "bind-format-references" {
        if args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(format_lineage::MAX_INPUT_BYTES)?;
        return serde_json::to_value(FormatLineage::from_records(&bytes)?).ok();
    }
    if matches!(cmd, "put-format-lineage" | "get-format-lineage") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-format-lineage" {
            let bytes = guard.read_catalog_update(dir, keys, format_lineage::MAX_BYTES)?;
            let lineage = FormatLineage::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            catalog.put_format_lineage(&selection.run, &lineage).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_format_lineage(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-lineage" | "put-lineage-with-receipt" | "get-lineage"
    ) {
        use scan_lineage::capture::Writer as _;
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd != "get-lineage" {
            let bytes = guard.read_catalog_update(dir, keys, scan_lineage::MAX_BYTES)?;
            let lineage = ScanLineage::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            if cmd == "put-lineage-with-receipt" {
                let sequence = catalog
                    .put_lineage_with_receipt(&selection.run, &lineage)
                    .ok()?;
                return Some(json!({"stored":true,"sequence":sequence}));
            }
            catalog.put_lineage(&selection.run, &lineage).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_lineage(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-format" | "get-format") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-format" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_FORMAT_SNAPSHOT_BYTES)?;
            let snapshot = FormatSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_format(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_format(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-format-comparison" | "get-format-comparison") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-format-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, format_comparison::MAX_BYTES)?;
            let pair = format_comparison::ComparisonSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_format_comparison(&selection.run, &pair).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_format_comparison(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-identity-comparison" | "get-identity-comparison") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-identity-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, comparison_snapshot::MAX_BYTES)?;
            let pair = StoredComparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_identity_comparison(&selection.run, &pair)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_identity_comparison(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-systemd-lineage-comparison" | "get-systemd-lineage-comparison"
    ) {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-systemd-lineage-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, systemd_comparison::MAX_BYTES)?;
            let pair = systemd_comparison::Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_systemd_comparison(&selection.run, &pair).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_systemd_comparison(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-compose-lineage-comparison" | "get-compose-lineage-comparison"
    ) {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-compose-lineage-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, compose_comparison::MAX_BYTES)?;
            let pair = compose_comparison::Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_compose_comparison(&selection.run, &pair).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_compose_comparison(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-networkmanager-lineage-comparison" | "get-networkmanager-lineage-comparison"
    ) {
        use ds_domain::formats::lineage::networkmanager_comparison::{
            Comparison, Store, MAX_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-networkmanager-lineage-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let pair = Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_networkmanager_comparison(&selection.run, &pair)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_networkmanager_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(cmd, "put-reuse" | "get-reuse") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-reuse" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_REUSE_SNAPSHOT_BYTES)?;
            let snapshot = ReuseSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_reuse(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_reuse(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-reuse-review" | "get-reuse-review") {
        use ds_domain::credential_reuse::review::{self, storage::Store};
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-reuse-review" {
            let bytes = guard.read_catalog_update(dir, keys, review::MAX_BYTES)?;
            let review = review::Review::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_reuse_review(&selection.run, &review).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_reuse_review(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-openpgp" | "get-openpgp") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-openpgp" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_OPENPGP_SNAPSHOT_BYTES)?;
            let snapshot = OpenPgpSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_openpgp(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_openpgp(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-openpgp-workload-comparison" | "get-openpgp-workload-comparison"
    ) {
        use ds_domain::openpgp::workloads::comparison::{storage::Store, Comparison, MAX_BYTES};

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-openpgp-workload-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_openpgp_workload_comparison(&selection.run, &comparison)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_openpgp_workload_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(cmd, "put-ssh" | "get-ssh") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-ssh" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_SSH_SNAPSHOT_BYTES)?;
            let snapshot = SshSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_ssh(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_ssh(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-x509-comparison" | "get-x509-comparison") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-x509-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, x509_comparison::MAX_BYTES)?;
            let pair = x509_comparison::Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_x509_comparison(&selection.run, &pair).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_x509_comparison(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-x509" | "get-x509") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-x509" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_X509_SNAPSHOT_BYTES)?;
            let snapshot = X509Snapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_x509(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_x509(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-keepass" | "get-keepass") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-keepass" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_KEEPASS_SNAPSHOT_BYTES)?;
            let snapshot = KeepassSnapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_keepass(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_keepass(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "put-keepass-workload-comparison" | "get-keepass-workload-comparison"
    ) {
        use ds_domain::keepass::workloads::comparison::{storage::Store, Comparison, MAX_BYTES};

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-keepass-workload-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_keepass_workload_comparison(&selection.run, &comparison)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_keepass_workload_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if cmd == "replay-keepass-workload-comparison" {
        use ds_domain::keepass::workloads::comparison::storage::{
            ReplayRequest, MAX_REPLAY_REQUEST_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let sources =
            ReplayRequest::decode(&guard.read_local_selection(MAX_REPLAY_REQUEST_BYTES)?)?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .replay_keepass_workload_comparison(&selection.run, &sources)
                .ok()?,
        )
        .ok();
    }
    if cmd == "replay-gradle-workload-comparison" {
        use ds_domain::formats::lineage::gradle_workloads::comparison::storage::{
            ReplayRequest, MAX_REPLAY_REQUEST_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let request =
            ReplayRequest::decode(&guard.read_local_selection(MAX_REPLAY_REQUEST_BYTES)?)?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .replay_gradle_workload_comparison(&selection.run, &request)
                .ok()?,
        )
        .ok();
    }
    if matches!(
        cmd,
        "put-cargo-registry-workload-comparison" | "get-cargo-registry-workload-comparison"
    ) {
        use ds_domain::formats::lineage::cargo_registry_workloads::comparison::storage::{
            Archive, Store, MAX_INPUT_BYTES,
        };
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-cargo-registry-workload-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_INPUT_BYTES)?;
            let archive = Archive::from_records(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_cargo_registry_workload_comparison(&selection.run, &archive)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_cargo_registry_workload_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(
        cmd,
        "put-pip-tls-workload-comparison"
            | "get-pip-tls-workload-comparison"
            | "put-gradle-workload-comparison"
            | "get-gradle-workload-comparison"
    ) {
        use ds_domain::formats::lineage::{
            gradle_workloads::comparison::{storage::Store as _, Comparison as GradleComparison},
            pip_tls_workloads::comparison::{
                storage::Store as _, Comparison as PipComparison, MAX_BYTES,
            },
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        macro_rules! store_comparison {
            ($comparison:ty, $put:ident) => {{
                let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
                let comparison = <$comparison>::decode(&bytes)?;
                let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
                catalog.$put(&selection.run, &comparison).ok()?;
                Some(json!({"stored":true}))
            }};
        }
        match cmd {
            "put-pip-tls-workload-comparison" => {
                return store_comparison!(PipComparison, put_pip_tls_workload_comparison)
            }
            "put-gradle-workload-comparison" => {
                return store_comparison!(GradleComparison, put_gradle_workload_comparison)
            }
            _ => {}
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return if cmd == "get-gradle-workload-comparison" {
            serde_json::to_value(
                catalog
                    .read_gradle_workload_comparison(&selection.run)
                    .ok()??,
            )
            .ok()
        } else {
            serde_json::to_value(
                catalog
                    .read_pip_tls_workload_comparison(&selection.run)
                    .ok()??,
            )
            .ok()
        };
    }
    if matches!(
        cmd,
        "get-x509-request-comparison" | "export-x509-request-comparison-source"
    ) {
        let selection = Selection::parse(&mut args)?;
        let destination = if cmd == "export-x509-request-comparison-source" {
            Some(args.next()?.to_str()?.parse::<u32>().ok()?)
        } else {
            None
        };
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        if let Some(destination) = destination {
            let source = catalog
                .export_x509_request_comparison_source(&selection.run, destination)
                .ok()?;
            return serde_json::from_slice(&source.encode()?).ok();
        }
        return serde_json::to_value(
            catalog
                .read_x509_request_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(
        cmd,
        "review-tls-key-file-history" | "from-tls-key-file-history"
    ) {
        use ds_domain::x509::tls_key_history::{Snapshot, TlsConfigurationKind, MAX_BYTES};

        let response = |result| {
            serde_json::to_value(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result,
            })
            .ok()
        };
        if cmd == "from-tls-key-file-history" {
            if args.next().is_some() {
                return None;
            }
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            return response(serde_json::to_value(snapshot.history()).ok()?);
        }

        let selection = Selection::parse(&mut args)?;
        let configuration = match args.next()?.to_str()? {
            "apache" => TlsConfigurationKind::Apache,
            "nginx" => TlsConfigurationKind::Nginx,
            _ => return None,
        };
        let earlier = args.next()?.to_str()?.parse().ok()?;
        let later = args.next()?.to_str()?.parse().ok()?;
        if selection.domain != DOMAIN {
            return None;
        }
        let export = match args.next() {
            None => false,
            Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
            _ => return None,
        };
        if export {
            guard.require_snapshot_output().ok()?;
        }
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        if export {
            let snapshot = catalog
                .tls_key_file_history_snapshot(&selection.run, configuration, [earlier, later])
                .ok()?;
            return serde_json::from_slice(&snapshot.encode()?).ok();
        }
        let result = catalog
            .review_tls_key_file_history(&selection.run, configuration, [earlier, later])
            .ok()?;
        return response(serde_json::to_value(result).ok()?);
    }
    if matches!(
        cmd,
        "put-apache-tls-certificate-comparison"
            | "get-apache-tls-certificate-comparison"
            | "put-nginx-tls-certificate-comparison"
            | "get-nginx-tls-certificate-comparison"
    ) {
        use ds_domain::x509::{apache_tls, nginx_tls};

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        match cmd {
            "put-apache-tls-certificate-comparison" => {
                use apache_tls::comparison::{Request, MAX_REQUEST_BYTES};
                let request =
                    Request::decode(&guard.read_catalog_update(dir, keys, MAX_REQUEST_BYTES)?)?;
                let mut catalog =
                    SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
                catalog
                    .put_apache_tls_certificate_comparison(&selection.run, request)
                    .ok()?;
                return Some(json!({"stored":true}));
            }
            "put-nginx-tls-certificate-comparison" => {
                use nginx_tls::comparison::{Request, MAX_REQUEST_BYTES};
                let request =
                    Request::decode(&guard.read_catalog_update(dir, keys, MAX_REQUEST_BYTES)?)?;
                let mut catalog =
                    SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
                catalog
                    .put_nginx_tls_certificate_comparison(&selection.run, request)
                    .ok()?;
                return Some(json!({"stored":true}));
            }
            _ => {}
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        if cmd == "get-nginx-tls-certificate-comparison" {
            return serde_json::to_value(
                catalog
                    .read_nginx_tls_certificate_comparison(&selection.run)
                    .ok()??,
            )
            .ok();
        }
        return serde_json::to_value(
            catalog
                .read_apache_tls_certificate_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(
        cmd,
        "put-postgres-client-certificate-comparison" | "get-postgres-client-certificate-comparison"
    ) {
        use ds_domain::x509::postgres_tls::comparison::storage::{Request, MAX_REQUEST_BYTES};

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-postgres-client-certificate-comparison" {
            let request =
                Request::decode(&guard.read_catalog_update(dir, keys, MAX_REQUEST_BYTES)?)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            catalog
                .put_postgres_client_certificate_comparison(&selection.run, request)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_postgres_client_certificate_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if cmd == "replay-java-tls-workload-comparison" {
        use ds_domain::x509::java_tls::workloads::comparison::storage::{
            ReplayRequest, MAX_REPLAY_REQUEST_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let sources =
            ReplayRequest::decode(&guard.read_local_selection(MAX_REPLAY_REQUEST_BYTES)?)?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .replay_java_tls_workload_comparison(&selection.run, &sources)
                .ok()?,
        )
        .ok();
    }
    if matches!(
        cmd,
        "put-java-tls-workload-comparison" | "get-java-tls-workload-comparison"
    ) {
        use ds_domain::x509::java_tls::workloads::comparison::{
            storage::Store, Comparison, MAX_BYTES,
        };

        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-java-tls-workload-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_java_tls_workload_comparison(&selection.run, &comparison)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_java_tls_workload_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(cmd, "put-keepass-comparison" | "get-keepass-comparison") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-keepass-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, MAX_COMPARISON_BYTES)?;
            let comparison = KeepassComparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_keepass_comparison(&selection.run, &comparison)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_keepass_comparison(&selection.run).ok()??).ok();
    }
    if matches!(cmd, "put-kubernetes" | "get-kubernetes") {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-kubernetes" {
            let bytes = guard.read_catalog_update(dir, keys, kubernetes::MAX_BYTES)?;
            let snapshot = kubernetes::Snapshot::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog.put_kubernetes(&selection.run, &snapshot).ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_kubernetes(&selection.run).ok()??).ok();
    }
    if matches!(
        cmd,
        "bind-kubernetes-source" | "bind-kubernetes-comparison-source"
    ) {
        let selection = Selection::parse(&mut args)?;
        let first = RunId::parse(args.next()?.to_str()?)?;
        let later = if cmd == "bind-kubernetes-comparison-source" {
            Some(RunId::parse(args.next()?.to_str()?)?)
        } else {
            None
        };
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        guard.restrict_catalog(dir, keys, true).ok()?;
        let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
        if let Some(later) = later {
            catalog
                .bind_kubernetes_comparison_source(&selection.run, [&first, &later])
                .ok()?;
        } else {
            catalog
                .bind_kubernetes_source(&selection.run, &first)
                .ok()?;
        }
        return Some(json!({"schema_version":1,"bound":true}));
    }
    if cmd == "export-kubernetes-source" {
        let selection = Selection::parse(&mut args)?;
        let scan = args.next()?.to_str()?.parse::<u32>().ok()?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        let source = catalog
            .export_kubernetes_source(&selection.run, scan)
            .ok()?;
        return serde_json::from_slice(&source.encode()?).ok();
    }
    if cmd == "export-kubernetes-comparison-source" {
        let selection = Selection::parse(&mut args)?;
        let scans = [args.next()?, args.next()?].map(|arg| arg.to_str()?.parse::<u32>().ok());
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let scans = [scans[0]?, scans[1]?];
        guard.require_snapshot_output().ok()?;
        let (dir, keys) = selection.directories();
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        let source = catalog
            .export_kubernetes_comparison_source(&selection.run, scans)
            .ok()?;
        return serde_json::from_slice(&source.encode()?).ok();
    }
    if matches!(
        cmd,
        "put-kubernetes-comparison" | "get-kubernetes-comparison"
    ) {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "put-kubernetes-comparison" {
            let bytes = guard.read_catalog_update(dir, keys, kube_comparison::MAX_BYTES)?;
            let value = kube_comparison::Comparison::decode(&bytes)?;
            let mut catalog = SqliteGraphCatalog::local(guard, dir, keys, DOMAIN, true).ok()?;
            catalog
                .put_kubernetes_comparison(&selection.run, &value)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_kubernetes_comparison(&selection.run).ok()??)
            .ok();
    }
    if matches!(
        cmd,
        "list-formats"
            | "list-format-comparisons"
            | "list-systemd-lineage-comparisons"
            | "list-compose-lineage-comparisons"
            | "list-networkmanager-lineage-comparisons"
            | "list-identity-comparisons"
            | "list-capture-format-impact-comparisons"
            | "list-capture-lineage-comparisons"
            | "list-aws-profile-comparisons"
            | "list-gnupg-keyring-comparisons"
            | "list-move-reviews"
            | "list-reuse"
            | "list-reuse-reviews"
            | "list-openpgp"
            | "list-openpgp-workload-comparisons"
            | "list-ssh"
            | "list-x509"
            | "list-x509-comparisons"
            | "list-keepass"
            | "list-keepass-comparisons"
            | "list-keepass-workload-comparisons"
            | "list-pip-tls-workload-comparisons"
            | "list-gradle-workload-comparisons"
            | "list-cargo-registry-workload-comparisons"
            | "list-java-tls-workload-comparisons"
            | "list-kubernetes"
            | "list-kubernetes-comparisons"
    ) {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?;
        let after = match args.next() {
            Some(cursor) => Some(RunId::parse(cursor.to_str()?)?),
            None => None,
        };
        if domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let mut catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
        return match cmd {
            "list-formats" => serde_json::to_value(catalog.list_formats(after.as_ref()).ok()?).ok(),
            "list-format-comparisons" => {
                serde_json::to_value(catalog.list_format_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-systemd-lineage-comparisons" => {
                serde_json::to_value(catalog.list_systemd_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-compose-lineage-comparisons" => {
                serde_json::to_value(catalog.list_compose_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-networkmanager-lineage-comparisons" => {
                use ds_domain::formats::lineage::networkmanager_comparison::Store;

                serde_json::to_value(
                    catalog
                        .list_networkmanager_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-identity-comparisons" => {
                serde_json::to_value(catalog.list_identity_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-capture-format-impact-comparisons" => {
                use ds_domain::formats::occurrence_review::capture_impact::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_capture_impact_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-capture-lineage-comparisons" => {
                use ds_domain::scan_lineage::capture::comparison::storage::Store as _;
                serde_json::to_value(
                    catalog
                        .list_capture_lineage_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-aws-profile-comparisons" => {
                serde_json::to_value(catalog.list_aws_profile_comparisons(after.as_ref()).ok()?)
                    .ok()
            }
            "list-gnupg-keyring-comparisons" => {
                use ds_domain::openpgp::gnupg::comparison::storage::Store as _;
                serde_json::to_value(
                    catalog
                        .list_gnupg_keyring_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-move-reviews" => {
                use ds_domain::file_objects::move_review::storage::Store;
                serde_json::to_value(catalog.list_move_reviews(after.as_ref()).ok()?).ok()
            }
            "list-reuse" => serde_json::to_value(catalog.list_reuse(after.as_ref()).ok()?).ok(),
            "list-reuse-reviews" => {
                use ds_domain::credential_reuse::review::storage::Store;
                serde_json::to_value(catalog.list_reuse_reviews(after.as_ref()).ok()?).ok()
            }
            "list-openpgp" => serde_json::to_value(catalog.list_openpgp(after.as_ref()).ok()?).ok(),
            "list-openpgp-workload-comparisons" => {
                use ds_domain::openpgp::workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_openpgp_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-ssh" => serde_json::to_value(catalog.list_ssh(after.as_ref()).ok()?).ok(),
            "list-x509" => serde_json::to_value(catalog.list_x509(after.as_ref()).ok()?).ok(),
            "list-x509-comparisons" => {
                serde_json::to_value(catalog.list_x509_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-keepass" => serde_json::to_value(catalog.list_keepass(after.as_ref()).ok()?).ok(),
            "list-keepass-comparisons" => {
                serde_json::to_value(catalog.list_keepass_comparisons(after.as_ref()).ok()?).ok()
            }
            "list-keepass-workload-comparisons" => {
                use ds_domain::keepass::workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_keepass_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-pip-tls-workload-comparisons" => {
                use ds_domain::formats::lineage::pip_tls_workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_pip_tls_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-gradle-workload-comparisons" => {
                use ds_domain::formats::lineage::gradle_workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_gradle_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-cargo-registry-workload-comparisons" => {
                use ds_domain::formats::lineage::cargo_registry_workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_cargo_registry_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-kubernetes" => {
                serde_json::to_value(catalog.list_kubernetes(after.as_ref()).ok()?).ok()
            }
            "list-java-tls-workload-comparisons" => {
                use ds_domain::x509::java_tls::workloads::comparison::storage::Store;
                serde_json::to_value(
                    catalog
                        .list_java_tls_workload_comparisons(after.as_ref())
                        .ok()?,
                )
                .ok()
            }
            "list-kubernetes-comparisons" => {
                serde_json::to_value(catalog.list_kubernetes_comparisons(after.as_ref()).ok()?).ok()
            }
            _ => None,
        };
    }
    if matches!(
        cmd,
        "reconcile"
            | "move-candidates"
            | "trace"
            | "verify"
            | "copy"
            | "recover-catalog"
            | "recover-staged-catalog"
            | "history"
            | "diff"
            | "diff-location-coverage"
            | "diff-location-cohorts"
            | "coverage"
    ) {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        if cmd == "recover-catalog" {
            let destination = PathBuf::from(args.next()?);
            if args.next().is_some() {
                return None;
            }
            SqliteGraphCatalog::recover_copy_from(guard, &dir, &keys, &domain, &destination)
                .ok()?;
            return Some(json!({"schema_version":1,"verified":true,"recovered":true}));
        }
        if cmd == "recover-staged-catalog" {
            if args.next().is_some() {
                return None;
            }
            guard.restrict_catalog(&dir, &keys, true).ok()?;
            SqliteGraphCatalog::recover_staged_copy(guard, &dir, &keys, &domain).ok()?;
            return Some(json!({"schema_version":1,"verified":true,"recovered":true}));
        }
        if cmd == "copy" {
            let dest = PathBuf::from(args.next()?);
            let dest_keys = PathBuf::from(args.next()?);
            if args.next().is_some() {
                return None;
            }
            guard
                .restrict_catalog_copy((&dir, &keys), (&dest, &dest_keys))
                .ok()?;
            let db = SqliteGraphCatalog::local(guard, &dir, &keys, &domain, false).ok()?;
            db.copy_to(guard, &dest, &dest_keys).ok()?;
            return Some(json!({"schema_version":1,"verified":true}));
        }
        let mut db = read_catalog(guard, &dir, &keys, &domain)?;
        if cmd == "diff-location-coverage" {
            use ds_storage::graph::history::MAX_LOCATION_COVERAGE_CAPTURES;
            let earlier = RunId::parse(args.next()?.to_str()?)?;
            if args.next()? != "--" {
                return None;
            }
            let later: Vec<_> = args
                .take(MAX_LOCATION_COVERAGE_CAPTURES + 1)
                .map(|run| RunId::parse(run.to_str()?))
                .collect::<Option<_>>()?;
            let comparison = db.location_coverage_difference(&earlier, &later).ok()?;
            return Some(json!({"schema_version":1,"comparison":comparison}));
        }
        if cmd == "diff-location-cohorts" {
            use ds_storage::graph::history::MAX_LOCATION_COVERAGE_CAPTURES;
            let earlier: Vec<_> = args
                .by_ref()
                .take(MAX_LOCATION_COVERAGE_CAPTURES + 1)
                .take_while(|run| run != "--")
                .map(|run| RunId::parse(run.to_str()?))
                .collect::<Option<_>>()?;
            let later: Vec<_> = args
                .take(MAX_LOCATION_COVERAGE_CAPTURES + 1)
                .map(|run| RunId::parse(run.to_str()?))
                .collect::<Option<_>>()?;
            let comparison = db.location_cohort_difference(&earlier, &later).ok()?;
            return Some(json!({"schema_version":1,"comparison":comparison}));
        }
        if cmd == "reconcile" {
            use ds_storage::graph::reconcile::{Filter, Status};
            let first = RunId::parse(args.next()?.to_str()?)?;
            let second = RunId::parse(args.next()?.to_str()?)?;
            let mut filter = Filter::default();
            while let Some(flag) = args.next() {
                let value = args.next()?;
                let value = value.to_str()?;
                match flag.to_str()? {
                    "--after" if filter.after.is_none() => filter.after = Some(value.parse().ok()?),
                    "--profile" if filter.profile.is_none() => {
                        filter.profile = Some(ds_domain::snapshot::Profile::parse(value)?)
                    }
                    "--status" if filter.status.is_none() => {
                        filter.status = Some(Status::parse(value)?)
                    }
                    _ => return None,
                }
            }
            return Some(
                json!({"schema_version":1,"page":db.reconcile(&first,&second,filter).ok()?}),
            );
        }
        if cmd == "move-candidates" {
            let first = RunId::parse(args.next()?.to_str()?)?;
            let second = RunId::parse(args.next()?.to_str()?)?;
            let after = match args.next() {
                None => None,
                Some(flag) if flag == "--after" => Some(args.next()?.to_str()?.parse().ok()?),
                _ => return None,
            };
            if args.next().is_some() {
                return None;
            }
            return Some(
                json!({"schema_version":1,"page":db.move_candidates(&first,&second,after).ok()?}),
            );
        }
        if cmd == "trace" {
            let anchor = RunId::parse(args.next()?.to_str()?)?;
            let occurrence = args.next()?.into_string().ok()?;
            let after = match args.next() {
                None => 0,
                Some(n) => n.to_str()?.parse().ok()?,
            };
            if args.next().is_some() {
                return None;
            }
            return Some(
                json!({"schema_version":1,"absence_is_not_proof":true,"same_path_only":true,
                "observations":db.trace(&anchor,&occurrence,after).ok()?}),
            );
        }
        if cmd == "history" {
            let after = match args.next() {
                None => 0,
                Some(n) => n.to_str()?.parse().ok()?,
            };
            if args.next().is_some() {
                return None;
            }
            return Some(json!({"schema_version":1,"runs":db.history(after).ok()?}));
        }
        if cmd == "coverage" || cmd == "diff" {
            use ds_domain::coverage::CoverageReader;
            let first = RunId::parse(args.next()?.to_str()?)?;
            let reply = if cmd == "coverage" {
                json!(db.coverage(&first).ok()??)
            } else {
                let second = RunId::parse(args.next()?.to_str()?)?;
                json!({"schema_version":1,"comparison":db.difference(&first,&second).ok()?})
            };
            return args.next().is_none().then_some(reply);
        }
        if args.next().is_some() {
            return None;
        }
        db.verify().ok()?;
        return Some(json!({"schema_version":1,"verified":true}));
    }
    if matches!(
        cmd,
        "save-capture-lineage-comparison" | "get-capture-lineage-comparison"
    ) {
        use ds_domain::scan_lineage::capture::comparison::{
            storage::Store as _, Request, MAX_REQUEST_BYTES,
        };
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "save-capture-lineage-comparison" {
            let request =
                Request::decode(&guard.read_catalog_update(dir, keys, MAX_REQUEST_BYTES)?)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            let through = catalog
                .save_capture_lineage_comparison(&selection.run, request)
                .ok()?;
            return Some(json!({"stored":true,"references_through":through}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_capture_lineage_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if matches!(
        cmd,
        "save-aws-profile-comparison" | "get-aws-profile-comparison"
    ) {
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "save-aws-profile-comparison" {
            let request = aws_profile_archive::Request::decode(&guard.read_catalog_update(
                dir,
                keys,
                aws_profile_archive::MAX_REQUEST_BYTES,
            )?)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            catalog
                .save_aws_profile_comparison(&selection.run, request)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(catalog.read_aws_profile_comparison(&selection.run).ok()??)
            .ok();
    }
    if matches!(
        cmd,
        "save-gnupg-keyring-comparison" | "get-gnupg-keyring-comparison"
    ) {
        use ds_domain::openpgp::gnupg::comparison::storage::{
            Request, Store as _, MAX_REQUEST_BYTES,
        };
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        let (dir, keys) = selection.directories();
        if cmd == "save-gnupg-keyring-comparison" {
            let request =
                Request::decode(&guard.read_catalog_update(dir, keys, MAX_REQUEST_BYTES)?)?;
            let mut catalog = SqliteGraphCatalog::edit_existing(guard, dir, keys, DOMAIN).ok()?;
            catalog
                .save_gnupg_keyring_comparison(&selection.run, request)
                .ok()?;
            return Some(json!({"stored":true}));
        }
        guard.require_snapshot_output().ok()?;
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_gnupg_keyring_comparison(&selection.run)
                .ok()??,
        )
        .ok();
    }
    if cmd == "compare-capture-lineage" {
        use ds_domain::scan_lineage::capture::comparison::{Reader, Request, MAX_REQUEST_BYTES};
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        if args.next()? != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let request = Request::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
        let mut catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
        return serde_json::to_value(catalog.compare_capture_lineage(request).ok()??).ok();
    }
    if cmd == "capture-lineage-snapshot" {
        use ds_domain::scan_lineage::capture::{Reader, Request, MAX_REQUEST_BYTES};
        let selection = Selection::parse(&mut args)?;
        if selection.domain != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let request = Request::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
        let (dir, keys) = selection.directories();
        let mut catalog = read_catalog(guard, dir, keys, DOMAIN)?;
        return serde_json::to_value(
            catalog
                .read_capture_lineage(&selection.run, request)
                .ok()??,
        )
        .ok();
    }
    if cmd == "workload-receipt-page" {
        use ds_domain::scan_lineage::receipt_page::{Query, MAX_REQUEST_BYTES};
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        if args.next()? != DOMAIN || args.next().is_some() {
            return None;
        }
        guard.require_snapshot_output().ok()?;
        let query = Query::decode(&guard.read_local_selection(MAX_REQUEST_BYTES)?)?;
        let catalog = read_catalog(guard, &dir, &keys, DOMAIN)?;
        return serde_json::to_value(catalog.workload_receipt_page(query).ok()?).ok();
    }
    if matches!(cmd, "snapshot" | "lineage-snapshot") {
        let s = Selection::parse(&mut args)?;
        if args.next().is_some() || s.domain != DOMAIN {
            return None;
        }
        let scan = read_catalog(guard, &s.dir, &s.keys, DOMAIN)?
            .read_snapshot(&s.run)
            .ok()??;
        if cmd == "lineage-snapshot" {
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(scan_lineage::MAX_REFERENCE_BYTES)?;
            return serde_json::to_value(ScanLineage::from_reference_bytes(scan, &bytes)?).ok();
        }
        return serde_json::to_value(scan).ok();
    }
    if matches!(
        cmd,
        "catalog-triage" | "triage-snapshot" | "from-triage-snapshot"
    ) {
        return catalog_triage(guard, cmd, &mut args);
    }
    if matches!(cmd, "identity-impact-diff" | "identity-comparison-snapshot") {
        return compare_identity_impact(guard, &mut args, cmd == "identity-comparison-snapshot");
    }
    if cmd == "from-identity-comparison-snapshot" {
        enum ComparisonQuery {
            Summary,
            MembershipDecisions,
            Assertion(String),
            Path(String),
            Workloads(Option<WorkloadFormatFilter>, Option<String>),
        }
        let query = match args.next() {
            None => ComparisonQuery::Summary,
            Some(command) if command == "membership-decisions" => {
                ComparisonQuery::MembershipDecisions
            }
            Some(command) if command == "assertion" => {
                ComparisonQuery::Assertion(args.next()?.into_string().ok()?)
            }
            Some(command) if command == "path" => {
                ComparisonQuery::Path(args.next()?.into_string().ok()?)
            }
            Some(command) if command == "workloads" => {
                let (evidence, cursor) = match args.next() {
                    Some(flag) if flag == "--evidence" => (
                        Some(WorkloadFormatFilter::Declared(FormatEvidence::from_label(
                            args.next()?.to_str()?,
                        )?)),
                        args.next().map(|id| id.into_string()).transpose().ok()?,
                    ),
                    Some(flag) if flag == "--verified-evidence" => {
                        let label = FormatEvidence::from_label(args.next()?.to_str()?)?;
                        let (selection, cursor) = verified_selection(label, &mut args)?;
                        (
                            Some(WorkloadFormatFilter::VerifiedSelection(selection)),
                            cursor,
                        )
                    }
                    cursor => (None, cursor.map(|id| id.into_string()).transpose().ok()?),
                };
                ComparisonQuery::Workloads(evidence, cursor)
            }
            _ => return None,
        };
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(comparison_snapshot::MAX_BYTES)?;
        let snapshot = ComparisonSnapshot::decode(&bytes)?;
        let result = match query {
            ComparisonQuery::Summary => {
                serde_json::to_value(ComparisonImpact::from_snapshot(&snapshot)?)
            }
            ComparisonQuery::MembershipDecisions => {
                serde_json::to_value(snapshot.membership_decisions()?)
            }
            ComparisonQuery::Assertion(id) => {
                serde_json::to_value(AssertionInspection::from_snapshot(&snapshot, &id)?)
            }
            ComparisonQuery::Path(target) => {
                serde_json::to_value(PathInspection::from_snapshot(&snapshot, &target)?)
            }
            ComparisonQuery::Workloads(evidence, after) => {
                let comparison = WorkloadComparison::with_filter(&snapshot, evidence)?;
                serde_json::to_value(comparison.page(after.as_deref())?)
            }
        }
        .ok()?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result,
        }));
    }
    if cmd == "identity-snapshot" {
        return export_identity_snapshot(guard, &mut args);
    }
    if cmd == "identity-asset-history" {
        return export_asset_history(guard, &mut args);
    }
    if cmd == "identity-journal" {
        return export_identity_journal(guard, &mut args);
    }
    if cmd == "from-identity-journal" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(audit::MAX_BYTES)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: audit::Page::decode(&bytes)?,
        }));
    }
    if cmd == "identity-asset-timeline" {
        return export_asset_timeline(guard, &mut args);
    }
    if cmd == "from-identity-asset-timeline" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(asset_timeline::MAX_BYTES)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: asset_timeline::Page::decode(&bytes)?,
        }));
    }
    if cmd == "from-identity-asset-history" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(asset_history::MAX_BYTES)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: asset_history::Page::decode(&bytes)?,
        }));
    }
    if cmd == "from-workload-receipt-page" {
        use ds_domain::scan_lineage::receipt_page::{Page, MAX_BYTES};
        if args.next().is_some() {
            return None;
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: Page::decode(&bytes)?,
        }));
    }
    if matches!(
        cmd,
        "identity-occurrence-snapshot" | "identity-occurrence-comparison"
    ) {
        return export_occurrence_snapshot(
            guard,
            &mut args,
            cmd == "identity-occurrence-comparison",
        );
    }
    if cmd == "from-identity-occurrence-snapshot" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(occurrence_snapshot::MAX_BYTES)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: occurrence_snapshot::Snapshot::decode(&bytes)?,
        }));
    }
    if cmd == "from-identity-occurrence-comparison" {
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(occurrence_comparison::MAX_BYTES)?;
        let comparison = occurrence_comparison::Comparison::decode(&bytes)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: json!({"change": comparison.change(), "comparison": comparison}),
        }));
    }
    let mut format_snapshot = None;
    let mut identity_context = None;
    let mut snapshot_context = None;
    let mut snapshot_formats = None;
    let mut snapshot_verified_formats = None;
    let (cmd, g, domain, mode) = if cmd == "identity-view" {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        let asset = args.next()?.to_str()?.parse().ok()?;
        let at = args.next()?.into_string().ok()?;
        let mut options = IdentityViewOptions::default();
        let mut target_run = None;
        let query = loop {
            let word = args.next()?.into_string().ok()?;
            match word.as_str() {
                "lineage"
                | "impact"
                | "impact-evidence"
                | "impact-verified-evidence"
                | "overview"
                | "catalog"
                | "find"
                | "find-evidence"
                | "identity" => break word,
                "--compare-locations" if target_run.is_none() => {
                    target_run = Some(RunId::parse(args.next()?.to_str()?)?)
                }
                _ => options.flag(&word, &mut args)?,
            }
        };
        let catalog = read_catalog(guard, &dir, &keys, &domain)?;
        let reader = options.reader(&catalog, asset)?;
        let after = options.after.unwrap_or(0);
        let model = match target_run {
            Some(run) => reader.page_with_locations(&at, after, &run),
            None => reader.page(&at, after),
        }
        .ok()?;
        identity_context = Some(model.context);
        let mode = model.graph.mode();
        (query, model.graph, domain, mode)
    } else if cmd == "from-identity-snapshot" {
        let query = args.next()?.into_string().ok()?;
        if !matches!(
            query.as_str(),
            "lineage"
                | "impact"
                | "impact-evidence"
                | "impact-verified-evidence"
                | "overview"
                | "catalog"
                | "find"
                | "find-evidence"
                | "identity"
        ) {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(identity_snapshot::MAX_BYTES)?;
        let page = IdentitySnapshot::decode_page(&bytes)?;
        snapshot_context = Some(page.context);
        snapshot_formats = page.formats;
        snapshot_verified_formats = page.verified_formats;
        (
            query,
            page.graph,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-snapshot" {
        (
            args.next()?.into_string().ok()?,
            read_snapshot_pipe(guard)?,
            DOMAIN.to_owned(),
            ValidationMode::Catalog,
        )
    } else if cmd == "from-aws-profile-comparison" {
        use ds_domain::formats::lineage::aws_profiles::comparison::{Comparison, MAX_BYTES};
        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let comparison = Comparison::decode(&bytes)?;
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            }));
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-capture-lineage-comparison" {
        use ds_domain::scan_lineage::capture::comparison::{Comparison, MAX_BYTES};
        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let comparison = Comparison::decode(&bytes)?;
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            }));
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-capture-lineage-snapshot" {
        use ds_domain::scan_lineage::capture::{CaptureLineage, MAX_BYTES};
        let query = match args.next() {
            None => "source".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let (snapshot, graph) = CaptureLineage::decode_with_graph(&bytes)?;
        if query == "source" {
            return args.next().is_none().then(|| {
                json!(ds_sdk::Response {
                    schema_version: ds_sdk::CONTRACT_VERSION,
                    synthetic: true,
                    result: snapshot.source(),
                })
            });
        }
        let mode = graph.mode();
        (query, graph, DOMAIN.to_owned(), mode)
    } else if cmd == "from-lineage-snapshot" {
        let query = args.next()?.into_string().ok()?;
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(scan_lineage::MAX_BYTES)?;
        let graph = ScanLineage::decode(&bytes)?.graph().ok()?;
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if matches!(cmd, "from-format-lineage" | "from-format-lineage-source") {
        let query = args.next()?.into_string().ok()?;
        let file_coverage = matches!(
            query.as_str(),
            "npm-coverage"
                | "kubeconfig-coverage"
                | "maven-coverage"
                | "pip-tls-coverage"
                | "java-tls-coverage"
                | "ssh-config-coverage"
                | "aws-profile-coverage"
                | "gnupg-coverage"
                | "gradle-coverage"
                | "cargo-registry-coverage"
                | "git-credential-coverage"
                | "ansible-vault-coverage"
                | "apache-auth-coverage"
                | "apache-tls-coverage"
                | "nginx-tls-coverage"
                | "openvpn-coverage"
                | "networkmanager-coverage"
                | "postgres-tls-coverage"
                | "postgres-service-coverage"
                | "google-external-account-coverage"
        );
        if query == "snapshot" {
            guard.require_snapshot_output().ok()?;
        }
        let pipe = guard.restrict_to_snapshot_pipe().ok()?;
        let (lineage, source_inventory) = if cmd == "from-format-lineage-source" {
            use format_lineage::transfer::{Source, MAX_SOURCE_BYTES};

            let source = Source::decode(&pipe.read(MAX_SOURCE_BYTES)?)?;
            let inventory = if file_coverage {
                let profiles = source
                    .lineage()
                    .recorded_sources()?
                    .ordinals
                    .iter()
                    .map(|&ordinal| source.scan().profile_at(ordinal))
                    .collect::<Option<Vec<_>>>()?;
                Some(json!({"scan_run": source.scan_run(), "profiles": profiles}))
            } else {
                None
            };
            (source.into_lineage(), inventory)
        } else {
            (
                FormatLineage::decode(&pipe.read(format_lineage::MAX_BYTES)?)?,
                None,
            )
        };
        if query == "snapshot" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(lineage.format()).ok();
        }
        if query == "systemd-coverage" {
            if args.next().is_some() {
                return None;
            }
            let mut result = json!({
                    "observed_at": lineage.format().observed_at(),
                    "services": lineage.systemd_coverage()?,
                    "matched_references": lineage.reference_count(),
                    "incomplete_source_coverage": true,
                    "absence_is_not_proof": true,
            });
            if let Some(names) = lineage.systemd_names() {
                result["names"] = json!(names);
            }
            if let Some(files) = lineage.environment_files() {
                result["environment_files"] = json!(files);
            }
            if let Some(sources) = lineage.recorded_sources() {
                result["recorded_sources"] = json!(sources);
            }
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result,
            }));
        }
        if query == "compose-coverage" {
            if args.next().is_some() {
                return None;
            }
            let mut result = json!({
                "observed_at": lineage.format().observed_at(),
                "compose_secrets": lineage.compose_secrets()?,
                "matched_references": lineage.reference_count(),
                "incomplete_source_coverage": true,
                "absence_is_not_proof": true,
            });
            if let Some(builds) = lineage.compose_builds() {
                result["compose_builds"] = json!(builds);
            }
            if let Some(mounts) = lineage.compose_mounts() {
                result["compose_mounts"] = json!(mounts);
            }
            if let Some(files) = lineage.compose_environment() {
                result["compose_environment"] = json!(files);
            }
            if let Some(files) = lineage.compose_configs() {
                result["compose_configs"] = json!(files);
            }
            if let Some(sources) = lineage.recorded_sources() {
                result["recorded_sources"] = json!(sources);
            }
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result,
            }));
        }
        if file_coverage {
            if args.next().is_some() {
                return None;
            }
            let mut result = json!({
                "observed_at": lineage.format().observed_at(),
                "matched_references": lineage.reference_count(),
                "incomplete_source_coverage": true,
                "absence_is_not_proof": true,
            });
            match query.as_str() {
                "npm-coverage" => {
                    result["registries"] = json!(lineage.npm_registry_files()?.registries)
                }
                "kubeconfig-coverage" => {
                    result["kubeconfig_files"] = json!(lineage.kubeconfig_files()?)
                }
                "maven-coverage" => {
                    result["maven_server_files"] = json!(lineage.maven_server_files()?)
                }
                "pip-tls-coverage" => result["pip_tls_files"] = json!(lineage.pip_tls_files()?),
                "java-tls-coverage" => result["java_tls_files"] = json!(lineage.java_tls_files()?),
                "ssh-config-coverage" => {
                    result["ssh_config_files"] = json!(lineage.ssh_config_files()?)
                }
                "aws-profile-coverage" => {
                    let profiles = lineage.aws_profiles()?;
                    result["aws_profiles"] = json!(profiles);
                    result["cycle_members"] = json!(profiles.cycle_members());
                    result["matched_references"] = json!(profiles.matched_references());
                }
                "gnupg-coverage" => result["gnupg_files"] = json!(lineage.gnupg_files()?),
                "gradle-coverage" => result["gradle_files"] = json!(lineage.gradle_files()?),
                "cargo-registry-coverage" => {
                    result["cargo_registry"] = json!(lineage.cargo_registry()?)
                }
                "git-credential-coverage" => {
                    result["git_credential_files"] = json!(lineage.git_credential_files()?)
                }
                "ansible-vault-coverage" => {
                    result["ansible_vault_files"] = json!(lineage.ansible_vault_files()?)
                }
                "apache-auth-coverage" => {
                    result["apache_auth_files"] = json!(lineage.apache_auth_files()?)
                }
                "apache-tls-coverage" => {
                    result["apache_tls_files"] = json!(lineage.apache_tls_files()?)
                }
                "nginx-tls-coverage" => {
                    result["nginx_tls_files"] = json!(lineage.nginx_tls_files()?)
                }
                "openvpn-coverage" => result["openvpn_files"] = json!(lineage.openvpn_files()?),
                "networkmanager-coverage" => {
                    result["networkmanager_files"] = json!(lineage.networkmanager_files()?)
                }
                "postgres-tls-coverage" => {
                    result["postgres_tls_files"] = json!(lineage.postgres_tls_files()?)
                }
                "postgres-service-coverage" => {
                    result["postgres_service_files"] = json!(lineage.postgres_service_files()?)
                }
                "google-external-account-coverage" => {
                    result["google_external_account"] = json!(lineage.google_external_account()?)
                }
                _ => return None,
            }
            if let Some(sources) = lineage.recorded_sources() {
                result["recorded_sources"] = json!(sources);
            }
            if let Some(inventory) = source_inventory {
                result["source_inventory"] = inventory;
            }
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result,
            }));
        }
        if matches!(
            query.as_str(),
            "impact-evidence" | "compare-evidence-impact"
        ) {
            let evidence = FormatEvidence::from_label(args.next()?.to_str()?)?;
            let compare = query == "compare-evidence-impact";
            let start_flag = if compare { "--from" } else { "--as-of" };
            if args.next()?.to_str()? != start_flag {
                return None;
            }
            let start = args.next()?.into_string().ok()?;
            let end = if compare {
                if args.next()?.to_str()? != "--to" {
                    return None;
                }
                Some(args.next()?.into_string().ok()?)
            } else {
                None
            };
            let known = match args.next() {
                None => None,
                Some(flag) if flag == "--known-at" => Some(args.next()?.into_string().ok()?),
                _ => return None,
            };
            if args.next().is_some() {
                return None;
            }
            use ds_sdk::format_impact::{at, between};
            let result = match end {
                Some(end) => serde_json::to_value(between(
                    &lineage,
                    evidence,
                    &start,
                    &end,
                    known.as_deref(),
                )?),
                None => serde_json::to_value(at(&lineage, evidence, &start, known.as_deref())?),
            }
            .ok()?;
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result,
            }));
        }
        let graph = lineage.graph().ok()?;
        format_snapshot = Some(lineage.into_format());
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if cmd == "from-postgres-tls-certificate-review" {
        use ds_domain::x509::postgres_tls::{Review, MAX_BYTES};

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            return args
                .next()
                .is_none()
                .then(|| crate::verified_format::pki::postgres_tls_response(&review))?;
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-apache-tls-certificate-review" {
        use ds_domain::x509::apache_tls::{Review, MAX_BYTES};

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::pki::apache_tls_response(&review);
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-systemd-certificate-review" {
        use ds_domain::x509::systemd::{Review, MAX_BYTES};

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::file_lineage::workload_report(
                serde_json::to_value(review.report()?).ok()?,
            );
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-nginx-tls-certificate-review" {
        use ds_domain::x509::nginx_tls::{Review, MAX_BYTES};

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::file_lineage::workload_report(
                serde_json::to_value(review.report()?).ok()?,
            );
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-nginx-trust-bundle-review" {
        use ds_domain::x509::nginx_tls::{trust_bundle::Review, MAX_BYTES};

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::file_lineage::workload_report(
                serde_json::to_value(review.report()?).ok()?,
            );
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(cmd, "from-nginx-crl-review" | "from-apache-crl-review") {
        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        macro_rules! read_crl_review {
            ($review:ty, $limit:expr) => {{
                let bytes = guard.restrict_to_snapshot_pipe().ok()?.read($limit)?;
                let review = <$review>::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return crate::verified_format::file_lineage::workload_report(
                        serde_json::to_value(review.report()?).ok()?,
                    );
                }
                review.graph()?
            }};
        }
        let graph = if cmd == "from-apache-crl-review" {
            use ds_domain::x509::apache_tls::revocation::{Review, MAX_BYTES};
            read_crl_review!(Review, MAX_BYTES)
        } else {
            use ds_domain::x509::nginx_tls::{revocation::Review, MAX_BYTES};
            read_crl_review!(Review, MAX_BYTES)
        };
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if cmd == "from-format-snapshot" {
        let query = args.next()?.into_string().ok()?;
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(MAX_FORMAT_SNAPSHOT_BYTES)?;
        let snapshot = FormatSnapshot::decode(&bytes)?;
        let graph = snapshot.graph().ok()?;
        format_snapshot = Some(snapshot);
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if matches!(
        cmd,
        "from-npm-workload-review"
            | "from-kubeconfig-workload-review"
            | "from-maven-workload-review"
            | "from-pip-tls-workload-review"
            | "from-nginx-proxy-tls-workload-review"
            | "from-aws-profile-workload-review"
            | "from-gradle-workload-review"
            | "from-cargo-registry-workload-review"
            | "from-git-credential-workload-review"
            | "from-openvpn-workload-review"
            | "from-networkmanager-workload-review"
            | "from-compose-workload-review"
            | "from-ansible-vault-workload-review"
            | "from-ssh-config-workload-review"
            | "from-apache-auth-workload-review"
            | "from-google-external-account-workload-review"
            | "from-systemd-workload-review"
    ) {
        use crate::verified_format::file_lineage::workload_report;
        use ds_domain::formats::lineage::{
            ansible_vault_workloads, apache_auth_workloads, aws_profile_workloads,
            cargo_registry_workloads, compose_workloads, file_workloads, git_credential_workloads,
            google_external_account_workloads, gradle_workloads, kubeconfig_workloads,
            maven_workloads, networkmanager_workloads, nginx_proxy_tls_workloads, npm_workloads,
            openvpn_workloads, pip_tls_workloads, ssh_config_workloads, systemd_workloads,
        };

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(file_workloads::MAX_BYTES)?;
        let graph = match cmd {
            "from-npm-workload-review" => {
                let review = npm_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-kubeconfig-workload-review" => {
                let review = kubeconfig_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-maven-workload-review" => {
                let review = maven_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-pip-tls-workload-review" => {
                let review = pip_tls_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-nginx-proxy-tls-workload-review" => {
                let review = nginx_proxy_tls_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-aws-profile-workload-review" => {
                let review = aws_profile_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-gradle-workload-review" => {
                let review = gradle_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-cargo-registry-workload-review" => {
                let review = cargo_registry_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-git-credential-workload-review" => {
                let review = git_credential_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-openvpn-workload-review" => {
                let review = openvpn_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-networkmanager-workload-review" => {
                let review = networkmanager_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }

            "from-compose-workload-review" => {
                let review = compose_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-ansible-vault-workload-review" => {
                let review = ansible_vault_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-ssh-config-workload-review" => {
                let review = ssh_config_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-apache-auth-workload-review" => {
                let review = apache_auth_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-google-external-account-workload-review" => {
                let review = google_external_account_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            "from-systemd-workload-review" => {
                let review = systemd_workloads::Review::decode(&bytes)?;
                if query == "report" {
                    (args.next().is_none()).then_some(())?;
                    return workload_report(serde_json::to_value(review.report()?).ok()?);
                }
                review.graph()?
            }
            _ => return None,
        };
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if matches!(
        cmd,
        "compare-pip-tls-workload-reviews"
            | "from-pip-tls-workload-comparison"
            | "compare-gradle-workload-reviews"
            | "from-gradle-workload-comparison"
            | "compare-cargo-registry-workload-reviews"
            | "from-cargo-registry-workload-comparison"
            | "compare-google-external-account-workload-reviews"
            | "from-google-external-account-workload-comparison"
    ) {
        use ds_domain::formats::lineage::{
            cargo_registry_workloads::comparison::Comparison as CargoComparison,
            google_external_account_workloads::comparison::Comparison as GoogleComparison,
            gradle_workloads::comparison::Comparison as GradleComparison,
            pip_tls_workloads::comparison::{Comparison as PipComparison, MAX_BYTES},
        };

        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let from_records = matches!(
            cmd,
            "compare-pip-tls-workload-reviews"
                | "compare-gradle-workload-reviews"
                | "compare-cargo-registry-workload-reviews"
                | "compare-google-external-account-workload-reviews"
        );
        if from_records && !matches!(query.as_str(), "report" | "--snapshot") {
            return None;
        }
        let export = from_records && query == "--snapshot";
        if export {
            guard.require_snapshot_output().ok()?;
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        macro_rules! read_comparison {
            ($comparison:ty) => {{
                let comparison = if from_records {
                    <$comparison>::from_records(&bytes)
                } else {
                    <$comparison>::decode(&bytes)
                }?;
                if query == "report" || export {
                    (args.next().is_none()).then_some(())?;
                    return if export {
                        serde_json::to_value(comparison).ok()
                    } else {
                        crate::verified_format::file_lineage::workload_report(
                            serde_json::to_value(comparison.report()?).ok()?,
                        )
                    };
                }
                comparison.graph()?
            }};
        }
        let graph = match cmd {
            "compare-cargo-registry-workload-reviews"
            | "from-cargo-registry-workload-comparison" => {
                read_comparison!(CargoComparison)
            }
            "compare-gradle-workload-reviews" | "from-gradle-workload-comparison" => {
                read_comparison!(GradleComparison)
            }
            "compare-google-external-account-workload-reviews"
            | "from-google-external-account-workload-comparison" => {
                read_comparison!(GoogleComparison)
            }
            _ => read_comparison!(PipComparison),
        };
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if cmd == "from-keepass-workload-comparison" {
        use ds_domain::keepass::workloads::comparison::{Comparison, MAX_BYTES};
        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let comparison = Comparison::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::keepass::workload_comparison_response(&comparison);
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-keepass-workload-review" {
        use ds_domain::keepass::workloads::{Review, MAX_BYTES};
        let query = match args.next() {
            None => "report".into(),
            Some(query) => query.into_string().ok()?,
        };
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::keepass::workload_response(&review);
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-x509-bundle-expiry" {
        use ds_sdk::x509_workloads::expiry::bundle::{Bundle, MAX_BYTES};
        let (evaluated_at, days) = certificate_expiry_args(args)?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let bundle = Bundle::from_records(&bytes)?;
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: bundle.report(&evaluated_at, days)?,
        }));
    } else if cmd == "from-x509-workload-review" {
        use ds_domain::x509::workloads::{Review, MAX_BYTES};
        let query = args.next()?.into_string().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::pki::workload_review_response(&review);
        }
        if query == "expiry" {
            let (evaluated_at, days) = certificate_expiry_args(args)?;
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: review.expiry(&evaluated_at, days)?,
            }));
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-java-tls-workload-review" {
        use ds_domain::x509::java_tls::workloads::{Review, MAX_BYTES};
        let query = args.next()?.into_string().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            (args.next().is_none()).then_some(())?;
            return crate::verified_format::pki::java_workload_response(&review);
        }
        let node = args.next()?.into_string().ok()?;
        (args.next().is_none()).then_some(())?;
        let graph = review.graph()?;
        let view = Session::bind(guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
        let result = match query.as_str() {
            "lineage" => json!(view.lineage(&node, Direction::Both, None, Default::default())?),
            "impact" => json!(view.impact(&node, Default::default())?),
            _ => return None,
        };
        return Some(result);
    } else if matches!(
        cmd,
        "synthetic-pki-request" | "from-x509-request-comparison"
    ) {
        use ds_domain::x509::request::{Comparison, MAX_BYTES, MAX_FILE_BYTES};

        let (query, comparison) = if cmd == "from-x509-request-comparison" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (query, Comparison::decode(&bytes)?)
        } else {
            let at = ds_domain::graph::timestamp(args.next()?.to_str()?).ok()?;
            if at.timestamp_subsec_nanos() != 0 {
                return None;
            }
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&args.next()?), &cwd)?,
                ds_discovery::normalize(Path::new(&args.next()?), &cwd)?,
            ];
            let query = args.next()?.into_string().ok()?;
            if query == "snapshot" {
                guard.require_snapshot_output().ok()?;
            }
            let files = guard.restrict_to_local_files(&paths, MAX_FILE_BYTES).ok()?;
            (query, ds_pki::request::compare(files, at.timestamp())?)
        };
        if query == "report" {
            return args
                .next()
                .is_none()
                .then(|| crate::verified_format::pki::request_response(&comparison));
        }
        if query == "snapshot" && cmd == "synthetic-pki-request" {
            return args.next().is_none().then(|| json!(comparison));
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(cmd, "synthetic-pki-between" | "from-x509-comparison") {
        use ds_sdk::x509_comparison::{Comparison, MAX_BYTES};

        let (query, comparison) = if cmd == "from-x509-comparison" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (query, Comparison::decode(&bytes)?)
        } else {
            let earlier = args.next()?;
            let first = args.next()?;
            let later = args.next()?;
            let second = args.next()?;
            let query = args.next()?.into_string().ok()?;
            let earlier = ds_domain::graph::timestamp(earlier.to_str()?).ok()?;
            let later = ds_domain::graph::timestamp(later.to_str()?).ok()?;
            if earlier >= later
                || earlier.timestamp_subsec_nanos() != 0
                || later.timestamp_subsec_nanos() != 0
            {
                return None;
            }
            if query == "snapshot" {
                guard.require_snapshot_output().ok()?;
            }
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&first), &cwd)?,
                ds_discovery::normalize(Path::new(&second), &cwd)?,
            ];
            let files = guard
                .restrict_to_local_files(&paths, ds_pki::MAX_BUNDLE)
                .ok()?;
            let comparison = ds_pki::inspect_synthetic_comparison(
                files,
                [earlier.timestamp(), later.timestamp()],
            )?;
            (query, comparison)
        };
        match query.as_str() {
            "comparison" => {
                return args.next().is_none().then(|| {
                    json!(ds_sdk::Response {
                        schema_version: ds_sdk::CONTRACT_VERSION,
                        synthetic: true,
                        result: comparison.view(),
                    })
                });
            }
            "snapshot" if cmd == "synthetic-pki-between" => {
                return args.next().is_none().then(|| json!(comparison));
            }
            _ => {}
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-pki"
            | "synthetic-pki-file"
            | "synthetic-pki-context"
            | "synthetic-pki-verify"
            | "from-x509-snapshot"
    ) {
        let (query, snapshot) = if cmd == "from-x509-snapshot" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_X509_SNAPSHOT_BYTES)?;
            (query, X509Snapshot::decode(&bytes)?)
        } else {
            let at = ds_domain::graph::timestamp(args.next()?.to_str()?)
                .ok()?
                .timestamp();
            let target = if cmd == "synthetic-pki-file" {
                let cwd = std::env::current_dir().ok()?;
                Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?)
            } else {
                None
            };
            let query = args.next()?.into_string().ok()?;
            let snapshot = if let Some(target) = target {
                ds_pki::inspect_synthetic_snapshot_file(
                    guard
                        .restrict_to_local_file(&target, ds_pki::MAX_BUNDLE)
                        .ok()?,
                    at,
                )?
            } else {
                let pipe = guard.restrict_to_snapshot_pipe().ok()?;
                match cmd {
                    "synthetic-pki-verify" => {
                        let inspection = ds_pki::inspect_synthetic_certificate_pipe(pipe, at)?;
                        if query == "report" {
                            return args.next().is_none().then(
                                || json!({"schema_version":1,"synthetic":true,"result":inspection.report}),
                            );
                        }
                        if inspection.graph.is_none()
                            && !matches!(query.as_str(), "snapshot" | "inventory" | "revocation")
                        {
                            return None;
                        }
                        inspection.snapshot?
                    }
                    "synthetic-pki-context" => {
                        ds_pki::inspect_synthetic_context_snapshot_pipe(pipe, at)?
                    }
                    _ => ds_pki::inspect_synthetic_snapshot_pipe(pipe, at)?,
                }
            };
            (query, snapshot)
        };
        if query == "inventory" {
            return args
                .next()
                .is_none()
                .then(|| crate::verified_format::pki::inventory(&snapshot));
        }
        if query == "revocation" {
            let report = snapshot.revocation_report()?;
            return args.next().is_none().then(|| {
                json!(ds_sdk::Response {
                    schema_version: ds_sdk::CONTRACT_VERSION,
                    synthetic: true,
                    result: report,
                })
            });
        }
        if query == "snapshot" && cmd != "from-x509-snapshot" {
            return args.next().is_none().then(|| json!(snapshot));
        }
        (
            query,
            snapshot.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(cmd, "synthetic-gnupg-ownertrust" | "from-gnupg-ownertrust") {
        use ds_domain::openpgp::gnupg::ownertrust::{Review, MAX_BYTES};

        let (query, review) = if cmd == "from-gnupg-ownertrust" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (query, Review::decode(&bytes)?)
        } else {
            let at = args.next()?.into_string().ok()?;
            ds_domain::graph::timestamp(&at).ok()?;
            let keyring = args.next()?;
            let ownertrust = args.next()?;
            let query = args.next()?.into_string().ok()?;
            if query == "snapshot" {
                guard.require_snapshot_output().ok()?;
            }
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&keyring), &cwd)?,
                ds_discovery::normalize(Path::new(&ownertrust), &cwd)?,
            ];
            let files = guard
                .restrict_to_local_files(&paths, ds_pki::openpgp::MAX_INPUT)
                .ok()?;
            let review = ds_pki::openpgp::ownertrust::inspect(files, &at)?;
            (query, review)
        };
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: review.report()?,
            })
            .ok();
        }
        if query == "snapshot" && cmd == "synthetic-gnupg-ownertrust" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::from_slice(&review.encode()?).ok();
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-gnupg-ownertrust-comparison" | "from-gnupg-ownertrust-comparison"
    ) {
        use ds_domain::openpgp::gnupg::ownertrust::comparison::{Comparison, MAX_BYTES};

        let direct = cmd == "synthetic-gnupg-ownertrust-comparison";
        let (query, comparison) = if direct {
            let dates = [args.next()?, args.next()?, args.next()?];
            let dates = [dates[0].to_str()?, dates[1].to_str()?, dates[2].to_str()?];
            ds_domain::graph::capture_order(dates[0], dates[1], dates[2])?;
            let cwd = std::env::current_dir().ok()?;
            let mut paths = Vec::new();
            let mut selected = [[0; 2]; 2];
            for index in selected.iter_mut().flatten() {
                let path = ds_discovery::normalize(Path::new(&args.next()?), &cwd)?;
                *index = paths
                    .iter()
                    .position(|existing| existing == &path)
                    .unwrap_or_else(|| {
                        paths.push(path);
                        paths.len() - 1
                    });
            }
            let query = args.next()?.into_string().ok()?;
            if query == "snapshot" {
                guard.require_snapshot_output().ok()?;
            }
            let files = guard
                .restrict_to_local_files(&paths, ds_pki::openpgp::MAX_INPUT)
                .ok()?;
            (
                query,
                ds_pki::openpgp::ownertrust::compare(files, selected, dates)?,
            )
        } else {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (query, Comparison::decode(&bytes)?)
        };
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            })
            .ok();
        }
        if query == "snapshot" && direct {
            if args.next().is_some() {
                return None;
            }
            return serde_json::from_slice(&comparison.encode()?).ok();
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-gnupg-keyring-comparison" {
        use ds_domain::openpgp::gnupg::comparison::{Comparison, MAX_BYTES};

        let mut query = args.next()?.into_string().ok()?;
        let records = query == "--records";
        if records {
            query = args.next()?.into_string().ok()?;
        }
        if query == "snapshot" {
            guard.require_snapshot_output().ok()?;
        }
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let comparison = if records {
            Comparison::from_records(&bytes)?
        } else {
            Comparison::decode(&bytes)?
        };
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            })
            .ok();
        }
        if query == "snapshot" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::from_slice(&comparison.encode()?).ok();
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-gnupg-keyrings" {
        use ds_domain::openpgp::gnupg::{Review, MAX_BYTES};

        let query = args.next()?.into_string().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode(&bytes)?;
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: review.report()?,
            })
            .ok();
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "from-ssh-config-known-hosts"
            | "from-ssh-config-certificates"
            | "from-ssh-config-authorized-keys"
            | "from-ssh-config-server-key-policy"
    ) {
        use ds_domain::ssh::configuration::{Kind, Review, MAX_BYTES};
        let kind = match cmd {
            "from-ssh-config-certificates" => Kind::Certificates,
            "from-ssh-config-authorized-keys" => Kind::AuthorizedKeys,
            "from-ssh-config-server-key-policy" => Kind::ServerKeyPolicy,
            _ => Kind::KnownHosts,
        };
        let query = args.next()?.into_string().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let review = Review::decode_for(kind, &bytes)?;
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return Some(crate::verified_format::ssh::configuration_report(
                serde_json::to_value(review.report()?).ok()?,
            ));
        }
        (
            query,
            review.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "from-ssh-config-known-hosts-comparison" | "from-ssh-config-authorized-keys-comparison"
    ) {
        use ds_domain::ssh::configuration::comparison::{Comparison, ComparisonKind, MAX_BYTES};
        let kind = if cmd == "from-ssh-config-authorized-keys-comparison" {
            ComparisonKind::AuthorizedKeys
        } else {
            ComparisonKind::KnownHosts
        };
        let query = args.next()?.into_string().ok()?;
        let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
        let comparison = Comparison::decode_for(kind, &bytes)?;
        if query == "report" {
            if args.next().is_some() {
                return None;
            }
            return Some(crate::verified_format::ssh::configuration_report(
                serde_json::to_value(comparison.report()?).ok()?,
            ));
        }
        (
            query,
            comparison.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-ssh" | "synthetic-ssh-file" | "synthetic-ssh-between" | "from-ssh-snapshot"
    ) {
        use ds_pki::ssh::{inspect_file, inspect_pair, inspect_pipe, InputKind, MAX_INPUT};
        let (query, snapshot) = if cmd == "from-ssh-snapshot" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_SSH_SNAPSHOT_BYTES)?;
            (query, SshSnapshot::decode(&bytes)?)
        } else if cmd == "synthetic-ssh-between" {
            let kind = InputKind::parse(args.next()?.to_str()?)?;
            if kind == InputKind::Certificates {
                return None;
            }
            let earlier = args.next()?;
            let earlier_path = args.next()?;
            let later = args.next()?;
            let later_path = args.next()?;
            let at = args.next()?;
            let (earlier, later, at) = (earlier.to_str()?, later.to_str()?, at.to_str()?);
            ds_domain::graph::capture_order(earlier, later, at)?;
            let query = args.next()?.into_string().ok()?;
            let cwd = std::env::current_dir().ok()?;
            let files = [
                ds_discovery::normalize(Path::new(&earlier_path), &cwd)?,
                ds_discovery::normalize(Path::new(&later_path), &cwd)?,
            ];
            let files = guard.restrict_to_local_files(&files, MAX_INPUT).ok()?;
            (query, inspect_pair(files, kind, [earlier, later], at)?)
        } else {
            let at = args.next()?;
            let at = at.to_str()?;
            ds_domain::graph::timestamp(at).ok()?;
            let kind = InputKind::parse(args.next()?.to_str()?)?;
            let target = if cmd == "synthetic-ssh-file" {
                let cwd = std::env::current_dir().ok()?;
                Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?)
            } else {
                None
            };
            let query = args.next()?.into_string().ok()?;
            let snapshot = if let Some(target) = target {
                inspect_file(
                    guard.restrict_to_local_file(&target, MAX_INPUT).ok()?,
                    kind,
                    at,
                )?
            } else {
                inspect_pipe(guard.restrict_to_snapshot_pipe().ok()?, kind, at)?
            };
            (query, snapshot)
        };
        if query == "inventory" {
            let inventory = snapshot.inventory()?;
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":inventory}));
        }
        if query == "comparison" {
            let comparison = snapshot.comparison()?;
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":comparison}));
        }
        if query == "snapshot" && cmd != "from-ssh-snapshot" {
            return args.next().is_none().then(|| json!(snapshot));
        }
        (
            query,
            snapshot.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-openpgp"
            | "synthetic-openpgp-file"
            | "synthetic-openpgp-between"
            | "from-openpgp-snapshot"
    ) {
        use ds_pki::openpgp::{inspect_file, inspect_pair, inspect_pipe, MAX_INPUT};
        let (query, snapshot) = if cmd == "from-openpgp-snapshot" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_OPENPGP_SNAPSHOT_BYTES)?;
            (query, OpenPgpSnapshot::decode(&bytes)?)
        } else if cmd == "synthetic-openpgp-between" {
            let earlier = args.next()?;
            let earlier_path = args.next()?;
            let later = args.next()?;
            let later_path = args.next()?;
            let compared = args.next()?;
            let (earlier, later, compared) =
                (earlier.to_str()?, later.to_str()?, compared.to_str()?);
            ds_domain::graph::capture_order(earlier, later, compared)?;
            let query = args.next()?.into_string().ok()?;
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&earlier_path), &cwd)?,
                ds_discovery::normalize(Path::new(&later_path), &cwd)?,
            ];
            let files = guard.restrict_to_local_files(&paths, MAX_INPUT).ok()?;
            (query, inspect_pair(files, [earlier, later], compared)?)
        } else {
            let at = args.next()?;
            let at = at.to_str()?;
            ds_domain::graph::timestamp(at).ok()?;
            let target = if cmd == "synthetic-openpgp-file" {
                let cwd = std::env::current_dir().ok()?;
                Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?)
            } else {
                None
            };
            let query = args.next()?.into_string().ok()?;
            let snapshot = if let Some(target) = target {
                inspect_file(guard.restrict_to_local_file(&target, MAX_INPUT).ok()?, at)?
            } else {
                inspect_pipe(guard.restrict_to_snapshot_pipe().ok()?, at)?
            };
            (query, snapshot)
        };
        if query == "inventory" {
            let inventory = if let Some(pair) = snapshot.recorded_pair_inventory() {
                json!(pair)
            } else if let Some(files) = snapshot.recorded_inventory() {
                json!(files)
            } else if let Some(pair) = snapshot.paired_inventory() {
                json!(pair)
            } else {
                json!(snapshot.inventory()?)
            };
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":inventory}));
        }
        if query == "bindings" {
            let recorded = |report: ds_domain::openpgp::RecordedOpenPgpInventory| {
                let files = report.files.into_iter().map(|file| json!({
                    "ordinal":file.ordinal,"verified":file.inventory.verified_bindings.unwrap_or_default()
                })).collect::<Vec<_>>();
                json!({"capture":report.capture,"files":files})
            };
            let result = if let Some(pair) = snapshot.recorded_pair_inventory() {
                json!({"earlier":recorded(pair.earlier),"later":recorded(pair.later)})
            } else if let Some(report) = snapshot.recorded_inventory() {
                recorded(report)
            } else if let Some([earlier, later]) = snapshot.paired_bindings() {
                json!({"earlier":earlier,"later":later})
            } else {
                json!({"verified":snapshot.bindings()})
            };
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":result}));
        }
        if query == "comparison" {
            let comparison = snapshot.comparison()?;
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":comparison}));
        }
        if query == "snapshot" && cmd != "from-openpgp-snapshot" {
            return args.next().is_none().then(|| json!(snapshot));
        }
        (
            query,
            snapshot.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(cmd, "synthetic-kdbx-between" | "from-keepass-comparison") {
        let (query, snapshot) = if cmd == "from-keepass-comparison" {
            let query = args.next()?.into_string().ok()?;
            if matches!(query.as_str(), "earlier-snapshot" | "later-snapshot") {
                guard.require_snapshot_output().ok()?;
            }
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_COMPARISON_BYTES)?;
            (query, KeepassComparison::decode(&bytes)?)
        } else {
            compare_keepass_captures(guard, &mut args)?
        };
        if cmd == "from-keepass-comparison" {
            let [earlier, later] = snapshot.inventories();
            let inventory = match query.as_str() {
                "earlier-snapshot" => Some(earlier),
                "later-snapshot" => Some(later),
                _ => None,
            };
            if let Some(inventory) = inventory {
                (args.next().is_none()).then_some(())?;
                return serde_json::to_value(inventory).ok();
            }
        }
        if query == "source" {
            let [earlier, later] = snapshot.recorded_sources()?;
            return args.next().is_none().then(|| {
                json!({"schema_version":1,"synthetic":true,"result":{"earlier":earlier,"later":later}})
            });
        }
        if query == "comparison" {
            let result = snapshot.membership()?;
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":result}));
        }
        if query == "snapshot" && cmd == "synthetic-kdbx-between" {
            return args.next().is_none().then(|| json!(snapshot));
        }
        (
            query,
            snapshot.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "from-keepass-snapshot" {
        let query = args.next()?.into_string().ok()?;
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(MAX_KEEPASS_SNAPSHOT_BYTES)?;
        let snapshot = KeepassSnapshot::decode(&bytes)?;
        if query == "source" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(snapshot.recorded_source()?).ok();
        }
        if query == "inventory" {
            return args.next().is_none().then(
                || json!({"schema_version":1,"synthetic":true,"result":snapshot.inventory()}),
            );
        }
        (
            query,
            snapshot.graph()?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-kdbx-auth-file"
            | "synthetic-kdbx-inventory-file"
            | "synthetic-kdbx3-inventory-file"
    ) {
        use ds_discovery::kdbx;
        let at = args.next()?;
        let at = at.to_str()?;
        ds_domain::graph::timestamp(at).ok()?;
        let cwd = std::env::current_dir().ok()?;
        let target = ds_discovery::normalize(Path::new(&args.next()?), &cwd)?;
        let query_or_option = args.next()?;
        let (query, input) = if query_or_option == "--key-file" {
            let key = ds_discovery::normalize(Path::new(&args.next()?), &cwd)?;
            let query = args.next()?.into_string().ok()?;
            let input = guard
                .restrict_to_local_files_and_pipe([
                    (&target, kdbx::MAX_DATABASE_BYTES),
                    (&key, kdbx::MAX_KEY_FILE_BYTES),
                ])
                .ok()?;
            (query, kdbx::VaultInput::KeyFile(input))
        } else {
            let query = query_or_option.into_string().ok()?;
            let input = guard
                .restrict_to_local_file_and_pipe(&target, kdbx::MAX_DATABASE_BYTES)
                .ok()?;
            (query, kdbx::VaultInput::Password(input))
        };
        let graph = if cmd != "synthetic-kdbx-auth-file" {
            let inventory = if cmd == "synthetic-kdbx3-inventory-file" {
                kdbx::legacy_inventory_file(input)?
            } else {
                kdbx::inventory_file(input)?
            };
            if query == "inventory" {
                return args
                    .next()
                    .is_none()
                    .then(|| json!({"schema_version":1,"synthetic":true,"result":inventory}));
            }
            let snapshot = inventory.snapshot(at)?;
            if query == "snapshot" {
                return args.next().is_none().then(|| json!(snapshot));
            }
            snapshot.graph()?
        } else {
            let envelope = kdbx::authenticate_file(input)?;
            if query == "report" {
                return args
                    .next()
                    .is_none()
                    .then(|| json!({"schema_version":1,"synthetic":true,"result":envelope}));
            }
            envelope.graph(at)?
        };
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if matches!(cmd, "synthetic-kdbx" | "synthetic-kdbx-file") {
        use ds_discovery::kdbx;
        let at = args.next()?;
        let at = at.to_str().filter(|s| s.len() <= 64)?;
        ds_domain::graph::timestamp(at).ok()?;
        let target = if cmd == "synthetic-kdbx-file" {
            let cwd = std::env::current_dir().ok()?;
            Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?)
        } else {
            None
        };
        let query = args.next()?.into_string().ok()?;
        let header = if let Some(target) = target {
            kdbx::inspect_file(
                guard
                    .restrict_to_local_prefix(&target, kdbx::MAX_INPUT)
                    .ok()?,
            )?
        } else {
            kdbx::inspect_pipe(guard.restrict_to_snapshot_pipe().ok()?)?
        };
        if query == "report" {
            return args
                .next()
                .is_none()
                .then(|| json!({"schema_version":1,"synthetic":true,"result":header}));
        }
        (
            query,
            header.graph(at)?,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "synthetic-formats" {
        let at = args.next()?;
        let query = args.next()?.into_string().ok()?;
        let snapshot = ds_discovery::formats::project_synthetic_batch_pipe(
            guard.restrict_to_snapshot_pipe().ok()?,
            at.to_str()?,
        )?;
        if query == "snapshot" {
            if args.next().is_some() {
                return None;
            }
            return serde_json::to_value(snapshot).ok();
        }
        let graph = snapshot.graph().ok()?;
        format_snapshot = Some(snapshot);
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if cmd == "synthetic-config-refs" {
        let at = args.next()?;
        let query = args.next()?.into_string().ok()?;
        let inspection = ds_discovery::synthetic_references::inspect_pipe(
            guard.restrict_to_snapshot_pipe().ok()?,
            at.to_str()?,
        )?;
        if query == "references" {
            return args.next().is_none().then(
                || json!({"schema_version":1,"synthetic":true,"result":inspection.findings}),
            );
        }
        (
            query,
            inspection.graph,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-kubernetes-between" | "from-kubernetes-comparison"
    ) {
        use ds_domain::kubernetes::comparison::{Comparison, MAX_BYTES};

        let (query, comparison) = if cmd == "synthetic-kubernetes-between" {
            let earlier_at = args.next()?;
            let earlier_path = args.next()?;
            let later_at = args.next()?;
            let later_path = args.next()?;
            let compared_at = args.next()?;
            let times = [earlier_at.to_str()?, later_at.to_str()?];
            let compared_at = compared_at.to_str()?;
            ds_domain::graph::capture_order(times[0], times[1], compared_at)?;
            let query = args.next()?.into_string().ok()?;
            if query == "snapshot" {
                if args.next().is_some() {
                    return None;
                }
                guard.require_snapshot_output().ok()?;
            }
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&earlier_path), &cwd)?,
                ds_discovery::normalize(Path::new(&later_path), &cwd)?,
            ];
            let files = guard
                .restrict_to_local_files(&paths, ds_discovery::kubernetes::MAX_INPUT)
                .ok()?;
            let comparison = ds_discovery::kubernetes::inspect_pair(files, times, compared_at)?;
            if query == "snapshot" {
                return serde_json::to_value(comparison).ok();
            }
            (query, comparison)
        } else {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (query, Comparison::decode(&bytes)?)
        };
        if query == "changes" {
            if args.next().is_some() {
                return None;
            }
            let changes = ds_sdk::kubernetes::comparison::compare(&comparison)?;
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: changes,
            }));
        }
        let [earlier, later] = comparison.endpoints();
        let endpoint = match query.as_str() {
            "earlier" => earlier,
            "later" => later,
            _ => return None,
        };
        let query = args.next()?.into_string().ok()?;
        let inspection = ds_sdk::kubernetes::inspect(endpoint)?;
        if query == "references" {
            return args.next().is_none().then(|| {
                json!(ds_sdk::Response {
                    schema_version: ds_sdk::CONTRACT_VERSION,
                    synthetic: true,
                    result: inspection.findings,
                })
            });
        }
        (
            query,
            inspection.graph,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(cmd, "synthetic-kubernetes" | "from-kubernetes-snapshot") {
        let (query, snapshot) = if cmd == "synthetic-kubernetes" {
            let at = args.next()?;
            let query = args.next()?.into_string().ok()?;
            if query == "snapshot" {
                if args.next().is_some() {
                    return None;
                }
                guard.require_snapshot_output().ok()?;
            }
            let snapshot = ds_discovery::kubernetes::snapshot_pipe(
                guard.restrict_to_snapshot_pipe().ok()?,
                at.to_str()?,
            )?;
            if query == "snapshot" {
                return serde_json::to_value(snapshot).ok();
            }
            (query, snapshot)
        } else {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(kubernetes::MAX_BYTES)?;
            (query, kubernetes::Snapshot::decode(&bytes)?)
        };
        let inspection = ds_sdk::kubernetes::inspect(&snapshot)?;
        if query == "references" {
            return args.next().is_none().then(
                || json!({"schema_version":1,"synthetic":true,"result":inspection.findings}),
            );
        }
        (
            query,
            inspection.graph,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if matches!(
        cmd,
        "synthetic-credential-reuse"
            | "synthetic-credential-reuse-file"
            | "synthetic-credential-reuse-between"
            | "from-credential-reuse-snapshot"
    ) {
        use ds_discovery::credential_reuse;
        let (query, snapshot) = if cmd == "from-credential-reuse-snapshot" {
            let query = args.next()?.into_string().ok()?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_REUSE_SNAPSHOT_BYTES)?;
            (query, ReuseSnapshot::decode(&bytes)?)
        } else if cmd == "synthetic-credential-reuse-between" {
            let earlier = args.next()?;
            let earlier_path = args.next()?;
            let later = args.next()?;
            let later_path = args.next()?;
            let at = args.next()?;
            let (earlier, later, at) = (earlier.to_str()?, later.to_str()?, at.to_str()?);
            ds_domain::credential_reuse::capture_order(earlier, later, at)?;
            let query = args.next()?.into_string().ok()?;
            let cwd = std::env::current_dir().ok()?;
            let files = [
                ds_discovery::normalize(Path::new(&earlier_path), &cwd)?,
                ds_discovery::normalize(Path::new(&later_path), &cwd)?,
            ];
            let guard = guard
                .restrict_to_local_files(&files, credential_reuse::MAX_INPUT)
                .ok()?;
            (
                query,
                credential_reuse::inspect_pair(guard, [earlier, later], at)?,
            )
        } else {
            let at = args.next()?;
            let at = at.to_str().filter(|s| s.len() <= 64)?;
            ds_domain::graph::timestamp(at).ok()?;
            let target = if cmd == "synthetic-credential-reuse-file" {
                let cwd = std::env::current_dir().ok()?;
                Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?)
            } else {
                None
            };
            let query = args.next()?.into_string().ok()?;
            let snapshot = if let Some(target) = target {
                credential_reuse::inspect_file(
                    guard
                        .restrict_to_local_file(&target, credential_reuse::MAX_INPUT)
                        .ok()?,
                    at,
                )?
            } else {
                credential_reuse::inspect_pipe(guard.restrict_to_snapshot_pipe().ok()?, at)?
            };
            (query, snapshot)
        };
        if query == "snapshot" && cmd != "from-credential-reuse-snapshot" {
            return args.next().is_none().then(|| json!(snapshot));
        }
        let graph = snapshot.graph()?;
        if query == "matches" {
            return args
                .next()
                .is_none()
                .then(|| crate::verified_format::reuse::matches(&snapshot, &graph));
        }
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
    } else if cmd == "synthetic-vault" {
        let query = args.next()?.into_string().ok()?;
        let inspection =
            ds_discovery::vault_snapshot::inspect_pipe(guard.restrict_to_snapshot_pipe().ok()?)?;
        if query == "metadata" {
            return args.next().is_none().then(
                || json!({"schema_version":1,"synthetic":true,"result":inspection.metadata}),
            );
        }
        (
            query,
            inspection.graph,
            DOMAIN.to_owned(),
            ValidationMode::Synthetic,
        )
    } else if cmd == "demo" {
        let fixture = include_bytes!("../../../fixtures/graph-v1.json");
        (
            args.next()?.into_string().ok()?,
            decode(fixture, "domain.synthetic", ValidationMode::Synthetic).ok()?,
            "domain.synthetic".to_owned(),
            ValidationMode::Synthetic,
        )
    } else {
        let selected = Selection::parse(&mut args)?;
        (
            cmd.to_owned(),
            selected.load(guard)?,
            selected.domain,
            ValidationMode::Catalog,
        )
    };
    let mut view = Session::bind(guard, &g, &domain, mode)?;
    if let Some(snapshot) = format_snapshot.as_ref() {
        view = view.with_format_snapshot(snapshot);
    }
    let arg = args.next().map(|x| x.into_string()).transpose().ok()?;
    let arg = arg.as_deref();
    let result = match cmd.as_str() {
        "overview" if arg.is_none() => json!(view.overview()),
        "credential-coverage" if format_snapshot.is_some() => {
            json!(view.credential_coverage(FormatEvidence::from_label(arg?)?)?)
        }
        "find-evidence" if format_snapshot.is_some() => {
            let evidence = FormatEvidence::from_label(arg?)?;
            let filter = Filter {
                kind: None,
                asset_type: None,
                id_prefix: None,
                after_id: None,
                limit: 100,
            };
            let page = if let Some(second) = args.next() {
                view.catalog_by_format_evidence_pair(
                    filter,
                    evidence,
                    FormatEvidence::from_label(second.to_str()?)?,
                )?
            } else {
                view.catalog_by_format_evidence(filter, evidence)?
            };
            json!(page)
        }
        "find-evidence" | "impact-evidence"
            if identity_context.is_some() || snapshot_context.is_some() =>
        {
            let evidence = FormatEvidence::from_label(arg?)?;
            let local_formats = identity_context
                .as_ref()
                .and_then(IdentityViewContext::format_evidence);
            let declarations = snapshot_formats.as_ref().or(local_formats.as_ref())?;
            if cmd == "impact-evidence" {
                let context = snapshot_context.or_else(|| {
                    identity_context
                        .as_ref()
                        .map(IdentityViewContext::page_context)
                })?;
                let after = args.next().map(|x| x.into_string()).transpose().ok()?;
                json!(view.impact_by_declared_format_evidence(
                    context,
                    declarations,
                    evidence,
                    after.as_deref()
                )?)
            } else {
                json!(view.catalog_by_declared_format_evidence(
                    Filter {
                        kind: None,
                        asset_type: None,
                        id_prefix: None,
                        after_id: None,
                        limit: ds_domain::identity_lineage::MAX_MEMBERS,
                    },
                    declarations,
                    evidence,
                )?)
            }
        }
        "impact-verified-evidence" => {
            let evidence = FormatEvidence::from_label(arg?)?;
            let local_formats = identity_context
                .as_ref()
                .and_then(IdentityViewContext::verified_formats);
            let reports = snapshot_verified_formats.as_ref().or(local_formats)?;
            let context = snapshot_context.or_else(|| {
                identity_context
                    .as_ref()
                    .map(IdentityViewContext::page_context)
            })?;
            let (selection, after) = verified_selection(evidence, &mut args)?;
            json!(view.impact_by_verified_selection(
                context,
                reports,
                selection,
                after.as_deref()
            )?)
        }
        "catalog" | "find" => {
            let (id_prefix, profile) = match (cmd.as_str(), arg) {
                ("find", prefix) => (Some(prefix?), None),
                ("catalog", Some("--profile")) => {
                    (None, Some(Profile::parse(args.next()?.to_str()?)?))
                }
                _ => (None, None),
            };
            let after = if id_prefix.is_some() || profile.is_some() {
                args.next().map(|x| x.into_string()).transpose().ok()?
            } else {
                arg.map(str::to_owned)
            };
            let filter = Filter {
                kind: None,
                asset_type: None,
                id_prefix,
                after_id: after.as_deref(),
                limit: 100,
            };
            json!(match profile {
                Some(profile) => view.catalog_by_profile(filter, profile)?,
                None => view.catalog(filter)?,
            })
        }
        "timeline" | "impact-diff" => {
            let start = args.next()?.into_string().ok()?;
            let end = args.next()?.into_string().ok()?;
            let known = match args.next() {
                None => None,
                Some(flag) if flag == "--known-at" => Some(args.next()?.into_string().ok()?),
                _ => return None,
            };
            if cmd == "timeline" {
                json!(view.timeline(arg?, &start, &end, known.as_deref())?)
            } else {
                json!(view.impact_diff(arg?, &start, &end, known.as_deref(), Default::default())?)
            }
        }
        "lineage" => {
            let at = match args.next() {
                None => None,
                Some(flag)
                    if flag == "--as-of"
                        && identity_context.is_none()
                        && snapshot_context.is_none() =>
                {
                    Some(args.next()?.into_string().ok()?)
                }
                _ => return None,
            };
            json!(view.lineage(arg?, Direction::Both, at.as_deref(), Default::default())?)
        }
        "identity" => json!(view.identity(arg?)?),
        "impact" => match args.next() {
            None => json!(view.impact(arg?, Default::default())?),
            Some(flag)
                if flag == "--as-of"
                    && identity_context.is_none()
                    && snapshot_context.is_none() =>
            {
                let at = args.next()?.into_string().ok()?;
                let known = match args.next() {
                    None => None,
                    Some(f) if f == "--known-at" => Some(args.next()?.into_string().ok()?),
                    _ => return None,
                };
                json!(view.impact_at(arg?, &at, known.as_deref(), Default::default())?)
            }
            _ => return None,
        },
        "review" => json!(view.review(arg?)?),
        "plan" => {
            let action = match args.next()?.to_str()? {
                "remove-file" => Change::RemoveFile,
                "rotate" => Change::Rotate,
                "replace-certificate" => Change::ReplaceCertificate,
                "revoke-certificate" => Change::RevokeCertificate,
                _ => return None,
            };
            json!(view.plan(arg?, action, Default::default())?)
        }
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let mut result = result;
    if let Some(context) = identity_context {
        result
            .as_object_mut()?
            .insert("identity_view".into(), json!(context));
    }
    if let Some(context) = snapshot_context {
        let mut context = serde_json::to_value(context).ok()?;
        if let Some(formats) = snapshot_formats {
            context
                .as_object_mut()?
                .insert("format_evidence".into(), json!(formats));
        }
        if let Some(formats) = snapshot_verified_formats {
            context
                .as_object_mut()?
                .insert("verified_formats".into(), json!(formats));
        }
        result
            .as_object_mut()?
            .insert("identity_snapshot".into(), context);
    }
    Some(result)
}

fn reuse_review(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_domain::credential_reuse::{review, MAX_RECORDS};
    if cmd == "from-reuse-review" {
        let rotation_slot = match args.next() {
            None => None,
            Some(action) if action == "rotation" => Some(args.next()?.to_str()?.parse().ok()?),
            _ => return None,
        };
        if args.next().is_some() {
            return None;
        }
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(review::MAX_BYTES)?;
        let review = review::Review::decode(&bytes)?;
        if let Some(slot) = rotation_slot {
            return Some(json!(ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: ds_sdk::reuse_rotation::assess(&review, slot)?,
            }));
        }
        let mut result = json!({
            "compared_at": review.compared_at(),
            "through": review.through(),
            "bindings": review.bindings(),
            "matches": review.matches().collect::<Vec<_>>(),
        });
        if review.covers_recorded_occurrences() {
            result["pairs"] = json!(review.pairs().collect::<Vec<_>>());
        }
        if let Some(workloads) = review.workload_report() {
            result["workloads"] = json!(workloads);
        }
        return Some(json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result,
        }));
    }
    let selection = Selection::parse(&mut args)?;
    if selection.domain != DOMAIN {
        return None;
    }
    let mut through = None;
    let mut bindings = Vec::new();
    let mut recorded = false;
    let mut references = None;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--recorded" if !recorded && bindings.is_empty() => recorded = true,
            "--with-references" if references.is_none() => {
                references = Some(WorkloadReferences::Through(None))
            }
            "--references-through" if references.is_none() => {
                let cutoff = args.next()?.to_str()?.parse().ok()?;
                references = Some(WorkloadReferences::Through(Some(cutoff)))
            }
            "--bind" if !recorded && bindings.len() < MAX_RECORDS => {
                bindings.push(review::Selection {
                    slot: args.next()?.to_str()?.parse().ok()?,
                    event: args.next()?.to_str()?.parse().ok()?,
                })
            }
            _ => return None,
        }
    }
    let request = if recorded {
        None
    } else if references.is_some() {
        return None;
    } else {
        Some(review::Request::new(bindings, through)?)
    };
    guard.require_snapshot_output().ok()?;
    let (dir, keys) = selection.directories();
    let catalog = read_catalog(guard, dir, keys, DOMAIN)?;
    let review = match (request, references) {
        (Some(request), _) => catalog.review_reuse(&selection.run, &request),
        (None, Some(references)) => {
            catalog.review_recorded_reuse_with_references(&selection.run, through, references)
        }
        (None, None) => catalog.review_recorded_reuse(&selection.run, through),
    }
    .ok()?;
    serde_json::from_slice(&review.encode()?).ok()
}

fn compare_formats(
    guard: &OfflineGuard,
    command: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_discovery::formats::{project_synthetic_file_comparison, MAX_INPUT};
    use ds_domain::formats::comparison::{
        ComparisonSnapshot, RulePolicy, MAX_BYTES, MAX_PAIR_INPUT_BYTES,
    };
    use ds_domain::graph::timestamp;

    let action = |args: &mut dyn Iterator<Item = OsString>| {
        let action = args.next()?;
        if args.next().is_some() {
            return None;
        }
        match action.to_str()? {
            "changes" => Some(false),
            "snapshot" if command != "from-format-comparison" => {
                guard.require_snapshot_output().ok()?;
                Some(true)
            }
            _ => None,
        }
    };
    let (pair, export) = match command {
        "synthetic-formats-between" => {
            let earlier_at = args.next()?;
            let earlier_path = args.next()?;
            let later_at = args.next()?;
            let later_path = args.next()?;
            let export = action(&mut args)?;
            let times = [earlier_at.to_str()?, later_at.to_str()?];
            if timestamp(times[0]).ok()? >= timestamp(times[1]).ok()? {
                return None;
            }
            let cwd = std::env::current_dir().ok()?;
            let paths = [
                ds_discovery::normalize(Path::new(&earlier_path), &cwd)?,
                ds_discovery::normalize(Path::new(&later_path), &cwd)?,
            ];
            let inputs = guard.restrict_to_local_files(&paths, MAX_INPUT).ok()?;
            (project_synthetic_file_comparison(inputs, times)?, export)
        }
        "compare-format-snapshots" => {
            let position = |value: OsString| {
                let raw = value.to_str()?;
                let position: u8 = raw.parse().ok()?;
                (usize::from(position) < ds_domain::formats::MAX_SAMPLES
                    && raw == position.to_string())
                .then_some(position)
            };
            let positions = [position(args.next()?)?, position(args.next()?)?];
            let mut args = args.peekable();
            let policy = if args
                .peek()
                .is_some_and(|arg| arg == "--allow-different-rules")
            {
                args.next();
                RulePolicy::AllowDifferent
            } else {
                RulePolicy::RequireSame
            };
            let export = action(&mut args)?;
            let bytes = guard
                .restrict_to_snapshot_pipe()
                .ok()?
                .read(MAX_PAIR_INPUT_BYTES)?;
            (
                ComparisonSnapshot::from_report_lines_with_policy(&bytes, positions, policy)?,
                export,
            )
        }
        "from-format-comparison" => {
            action(&mut args)?;
            let bytes = guard.restrict_to_snapshot_pipe().ok()?.read(MAX_BYTES)?;
            (ComparisonSnapshot::decode(&bytes)?, false)
        }
        _ => return None,
    };
    if export {
        serde_json::to_value(pair).ok()
    } else {
        Some(json!({"schema_version":pair.schema_version(),"synthetic":true,"result":pair.view()}))
    }
}

fn compare_keepass_captures(
    guard: &OfflineGuard,
    args: &mut impl Iterator<Item = OsString>,
) -> Option<(String, KeepassComparison)> {
    use ds_discovery::kdbx::{self, Capture, ComparisonInput};

    let earlier_at = args.next()?;
    let earlier = args.next()?;
    let later_at = args.next()?;
    let later = args.next()?;
    let at = args.next()?;
    let times = [earlier_at.to_str()?, later_at.to_str()?];
    let at = at.to_str()?;
    ds_domain::graph::capture_order(times[0], times[1], at)?;
    let cwd = std::env::current_dir().ok()?;
    let earlier = ds_discovery::normalize(Path::new(&earlier), &cwd)?;
    let later = ds_discovery::normalize(Path::new(&later), &cwd)?;
    let earlier = (earlier.as_path(), kdbx::MAX_DATABASE_BYTES);
    let later = (later.as_path(), kdbx::MAX_DATABASE_BYTES);

    let mut keys = [None, None, None];
    let mut separate_passwords = false;
    let query = loop {
        let word = args.next()?.into_string().ok()?;
        let key = match word.as_str() {
            "--key-file" => &mut keys[0],
            "--earlier-key-file" => &mut keys[1],
            "--later-key-file" => &mut keys[2],
            "--separate-passwords" => {
                if separate_passwords {
                    return None;
                }
                separate_passwords = true;
                continue;
            }
            _ if word.starts_with("--") => return None,
            _ => break word,
        };
        if key.is_some() {
            return None;
        }
        *key = Some(ds_discovery::normalize(Path::new(&args.next()?), &cwd)?);
    };

    let [shared, earlier_key, later_key] = keys;
    let limit = kdbx::MAX_KEY_FILE_BYTES;
    let input = match (
        shared.as_deref(),
        earlier_key.as_deref(),
        later_key.as_deref(),
    ) {
        (None, None, None) => ComparisonInput::Password(
            guard
                .restrict_to_local_files_and_pipe([earlier, later])
                .ok()?,
        ),
        (Some(key), None, None) => ComparisonInput::KeyFile(
            guard
                .restrict_to_local_files_and_pipe([earlier, later, (key, limit)])
                .ok()?,
        ),
        (None, Some(key), None) => ComparisonInput::CaptureKeyFile(
            guard
                .restrict_to_local_files_and_pipe([earlier, later, (key, limit)])
                .ok()?,
            Capture::Earlier,
        ),
        (None, None, Some(key)) => ComparisonInput::CaptureKeyFile(
            guard
                .restrict_to_local_files_and_pipe([earlier, later, (key, limit)])
                .ok()?,
            Capture::Later,
        ),
        (None, Some(first), Some(second)) => ComparisonInput::KeyFiles(
            guard
                .restrict_to_local_files_and_pipe([earlier, later, (first, limit), (second, limit)])
                .ok()?,
        ),
        _ => return None,
    };
    let comparison = if separate_passwords {
        kdbx::compare_files_with_separate_passwords(input, times, at)?
    } else {
        kdbx::compare_files(input, times, at)?
    };
    Some((query, comparison))
}

fn reviews(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_storage::graph::reviews::{Annotation, Filter, Purpose, State};
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    if cmd == "annotate" {
        let run = RunId::parse(args.next()?.to_str()?)?;
        let occurrence = args.next()?.into_string().ok()?;
        let event_id = args.next()?.to_str()?.parse().ok()?;
        let prior = args.next()?.to_str()?.parse::<u32>().ok()?;
        let owner = args.next()?.to_str()?.parse().ok()?;
        let purpose = Purpose::parse(args.next()?.to_str()?)?;
        let state = State::parse(args.next()?.to_str()?)?;
        let effective = args.next()?.into_string().ok()?;
        if args.next().is_some() {
            return None;
        }
        let mut db = edit_catalog(guard, &dir, &keys, &domain)?;
        let seq = db
            .annotate(
                &run,
                &occurrence,
                Annotation {
                    event_id,
                    prior: (prior != 0).then_some(prior),
                    owner,
                    purpose,
                    state,
                    effective: &effective,
                },
            )
            .ok()?;
        return Some(json!({"schema_version":1,"sequence":seq}));
    }
    let mut db = read_catalog(guard, &dir, &keys, &domain)?;
    if cmd == "events" {
        let after = match args.next() {
            None => 0,
            Some(n) => n.to_str()?.parse().ok()?,
        };
        if args.next().is_some() {
            return None;
        }
        return Some(json!({"schema_version":1,"events":db.events(after).ok()?}));
    }
    let run = RunId::parse(args.next()?.to_str()?)?;
    let at = args.next()?.into_string().ok()?;
    let mut filter = Filter::default();
    while let Some(flag) = args.next() {
        let value = args.next()?;
        let value = value.to_str()?;
        match flag.to_str()? {
            "--through" if filter.through.is_none() => filter.through = Some(value.parse().ok()?),
            "--after" if filter.after.is_none() => filter.after = Some(value.parse().ok()?),
            "--owner" if filter.owner.is_none() => filter.owner = Some(value.parse().ok()?),
            "--profile" if filter.profile.is_none() => {
                filter.profile = Some(ds_domain::snapshot::Profile::parse(value)?)
            }
            "--purpose" if filter.purpose.is_none() => {
                filter.purpose = Some(Purpose::parse(value)?)
            }
            "--requires-review" if filter.requires_review.is_none() => {
                filter.requires_review = Some(value.parse().ok()?)
            }
            "--state" if filter.state.is_none() => filter.state = Some(State::parse(value)?),
            _ => return None,
        }
    }
    Some(json!({"schema_version":1,"page":db.reviews(&run,&at,filter).ok()?}))
}

fn identities(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    if matches!(cmd, "assign" | "assign-move") {
        use ds_storage::graph::identities::{Declaration, MoveDeclaration};
        let s = Selection::parse(&mut args)?;
        let occurrence = args.next()?.into_string().ok()?;
        let event = args.next()?.to_str()?.parse().ok()?;
        let prior: u32 = args.next()?.to_str()?.parse().ok()?;
        let asset_or_source = args.next()?.to_str()?.parse().ok()?;
        let version = args.next()?.to_str()?.parse().ok()?;
        let effective = args.next()?.into_string().ok()?;
        if args.next().is_some() {
            return None;
        }
        let mut db = edit_catalog(guard, &s.dir, &s.keys, &s.domain)?;
        let prior = (prior != 0).then_some(prior);
        let seq = if cmd == "assign" {
            db.declare_identity(
                &s.run,
                &occurrence,
                Declaration {
                    event,
                    prior,
                    asset: asset_or_source,
                    version,
                    effective: &effective,
                },
            )
            .ok()?
        } else {
            db.declare_reviewed_move(
                &s.run,
                &occurrence,
                MoveDeclaration {
                    event,
                    prior,
                    source_event: asset_or_source,
                    version,
                    effective: &effective,
                },
            )
            .ok()?
        };
        return Some(crate::verified_format::catalog_provenance(
            json!({"schema_version":1,"sequence":seq}),
            &s.domain,
        ));
    }
    if cmd == "identity-at" {
        let s = Selection::parse(&mut args)?;
        let occurrence = args.next()?.into_string().ok()?;
        let at = args.next()?.into_string().ok()?;
        let through = match args.next() {
            None => None,
            Some(flag) if flag == "--through" => Some(args.next()?.to_str()?.parse().ok()?),
            _ => return None,
        };
        if args.next().is_some() {
            return None;
        }
        let db = read_catalog(guard, &s.dir, &s.keys, &s.domain)?;
        let decision = db.identity_at(&s.run, &occurrence, &at, through).ok()?;
        return Some(crate::verified_format::catalog_provenance(
            json!({"schema_version":1,"result":decision}),
            &s.domain,
        ));
    }
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    if cmd == "compare-identities" {
        use ds_storage::graph::identities::CompareFilter;
        let first = RunId::parse(args.next()?.to_str()?)?;
        let second = RunId::parse(args.next()?.to_str()?)?;
        let at = args.next()?.into_string().ok()?;
        let mut filter = CompareFilter::default();
        while let Some(flag) = args.next() {
            let value = args.next()?;
            match flag.to_str()? {
                "--through" if filter.through.is_none() => {
                    filter.through = Some(value.to_str()?.parse().ok()?)
                }
                "--after" if filter.after.is_none() => {
                    filter.after = Some(value.to_str()?.parse().ok()?)
                }
                _ => return None,
            }
        }
        let db = read_catalog(guard, &dir, &keys, &domain)?;
        let page = db.compare_identities(&first, &second, &at, filter).ok()?;
        return Some(crate::verified_format::catalog_provenance(
            json!({"schema_version":1,"page":page}),
            &domain,
        ));
    }
    let membership = if cmd == "members" {
        Some((
            args.next()?.to_str()?.parse().ok()?,
            args.next()?.into_string().ok()?,
        ))
    } else {
        None
    };
    let (through, after) = identity_cursors(&mut args)?;
    let db = read_catalog(guard, &dir, &keys, &domain)?;
    let page = db
        .identity_page(
            membership.as_ref().map(|(id, t)| (*id, t.as_str())),
            through,
            after,
        )
        .ok()?;
    Some(crate::verified_format::catalog_provenance(
        json!({"schema_version":1,"page":page}),
        &domain,
    ))
}
