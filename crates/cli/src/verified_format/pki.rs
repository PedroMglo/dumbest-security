use super::{
    catalog_dirs, index_capture_paths, read_selection, source_versions, versioned_worker_output,
    OfflineGuard, SelectedFile, SqliteGraphCatalog,
};
use ds_domain::{
    file_objects::history::Capture,
    graph::timestamp,
    snapshot::DOMAIN,
    x509::{
        comparison::MAX_BYTES as MAX_COMPARISON_BYTES,
        instant,
        request::{
            Comparison as RequestComparison, MAX_BYTES as MAX_REQUEST_COMPARISON_BYTES,
            MAX_FILE_BYTES as MAX_REQUEST_FILE_BYTES,
        },
        workloads::Review as WorkloadReview,
        BundlePage, CertificateFile, Pkcs12Coverage, Pkcs12FileCoverage,
        RecordedCertificateSources, X509Snapshot, MAX_ITEMS, MAX_PEM_BUNDLE_BYTES,
        MAX_SNAPSHOT_BYTES,
    },
    RunId,
};
use ds_pki::{
    compare_recorded_certificates, compare_recorded_pem_pages, inspect_recorded_certificates,
    inspect_recorded_pem_page, verify_recorded_certificates,
    verify_recorded_certificates_with_crls, verify_recorded_certificates_with_pkcs8_envelope,
    PathValidation, RecordedComparison, RecordedInventory, RecordedInventoryPage,
    RecordedVerification, MAX_BUNDLE, MAX_RECORDED_POLICY_BYTES, MAX_RECORDED_POLICY_HEADER_BYTES,
};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
};

pub const WORKER: &str = "__recorded-certificates-worker";
const MAX_REPLY: usize = 2 * MAX_SNAPSHOT_BYTES;
const MAX_COMPARISON_REPLY: usize = MAX_COMPARISON_BYTES + 1024;
const MAX_FILE_INDEX_BYTES: usize = 192;

fn evaluation_second(at: &str) -> Option<i64> {
    let time = timestamp(at).ok()?;
    (time.timestamp_subsec_nanos() == 0 && time.timestamp() >= 0).then_some(time.timestamp())
}

pub fn review_java_tls(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let configuration = RunId::parse(args.next()?.to_str()?)?;
    let inventory = RunId::parse(args.next()?.to_str()?)?;
    let guard = OfflineGuard::enter().ok()?;
    java_result(args, &guard, || {
        guard.restrict_catalog(&dir, &keys, false).ok()?;
        SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false)
            .ok()?
            .review_java_tls_certificates(&configuration, &inventory)
            .ok()
    })
}

pub fn bind_java_tls(args: impl Iterator<Item = OsString>) -> Option<String> {
    let guard = OfflineGuard::enter().ok()?;
    java_result(args, &guard, || {
        let bytes = guard
            .restrict_to_snapshot_pipe()
            .ok()?
            .read(ds_domain::x509::java_tls::MAX_INPUT_BYTES)?;
        X509Snapshot::bind_java_tls_records(&bytes)
    })
}

pub fn review_postgres_tls(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let configuration = RunId::parse(args.next()?.to_str()?)?;
    let certificate_report = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "report" => false,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let review = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false)
        .ok()?
        .review_postgres_tls_certificates(&configuration, &certificate_report)
        .ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(postgres_tls_response(&review)?.to_string())
    }
}

pub(crate) fn postgres_tls_response(
    review: &ds_domain::x509::postgres_tls::Review,
) -> Option<Value> {
    Some(json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.summary()?,
    }))
}

pub fn review_apache_tls(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let configuration = RunId::parse(args.next()?.to_str()?)?;
    let certificate_report = RunId::parse(args.next()?.to_str()?)?;
    let declaration = args.next()?.to_str()?.parse().ok()?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "report" => false,
        _ => return None,
    };
    if args.next().is_some() || !ds_domain::x509::apache_tls::valid_declaration(declaration) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let review = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false)
        .ok()?
        .review_apache_tls_certificate(&configuration, &certificate_report, declaration)
        .ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(apache_tls_response(&review)?.to_string())
    }
}

pub(crate) fn apache_tls_response(review: &ds_domain::x509::apache_tls::Review) -> Option<Value> {
    Some(json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    }))
}

pub fn compare_catalog_tls(
    command: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    macro_rules! compare {
        ($request:ty, $limit:expr, $run:expr) => {{
            let request = <$request>::decode(&guard.read_local_selection($limit)?)?;
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            let comparison = ($run)(catalog, request)?;
            if export {
                return String::from_utf8(comparison.encode()?).ok();
            }
            serde_json::to_string(&ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            })
            .ok()
        }};
    }
    match command {
        "compare-catalog-apache-tls-certificates" => {
            use ds_domain::x509::apache_tls::comparison::{Request, MAX_REQUEST_BYTES};
            compare!(
                Request,
                MAX_REQUEST_BYTES,
                |catalog: SqliteGraphCatalog, request| {
                    catalog.compare_apache_tls_certificates(&request).ok()
                }
            )
        }
        "compare-catalog-nginx-tls-certificates" => {
            use ds_domain::x509::nginx_tls::comparison::{Request, MAX_REQUEST_BYTES};
            compare!(
                Request,
                MAX_REQUEST_BYTES,
                |catalog: SqliteGraphCatalog, request| {
                    catalog.compare_nginx_tls_certificates(request).ok()
                }
            )
        }
        _ => None,
    }
}

pub fn review_file_certificates(
    command: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<String> {
    use ds_domain::x509::{TlsWorkloadRequest, WORKLOAD_REQUEST_BYTES};
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let request = TlsWorkloadRequest::decode(&guard.read_local_selection(WORKLOAD_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let report = match command {
        "review-systemd-certificates" => {
            let review = catalog
                .review_systemd_certificates(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_value(review.report()?).ok()?
        }
        "review-nginx-tls-certificates" => {
            let review = catalog
                .review_nginx_tls_certificates(&report, &request)
                .ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_value(review.report()?).ok()?
        }
        "review-nginx-trust-bundle" => {
            let review = catalog.review_nginx_trust_bundle(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_value(review.report()?).ok()?
        }
        "review-nginx-crls" => {
            let review = catalog.review_nginx_crls(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_value(review.report()?).ok()?
        }
        "review-apache-crls" => {
            let review = catalog.review_apache_crls(&report, &request).ok()?;
            if export {
                return String::from_utf8(review.encode()?).ok();
            }
            serde_json::to_value(review.report()?).ok()?
        }
        _ => return None,
    };
    Some(super::file_lineage::workload_report(report)?.to_string())
}

fn java_result(
    mut args: impl Iterator<Item = OsString>,
    guard: &OfflineGuard,
    project: impl FnOnce() -> Option<X509Snapshot>,
) -> Option<String> {
    let mode = args.next()?;
    if args.next().is_some() {
        return None;
    }
    match mode.to_str()? {
        "snapshot" => {
            guard.require_snapshot_output().ok()?;
            String::from_utf8(project()?.encode()?).ok()
        }
        "inventory" => Some(inventory(&project()?).to_string()),
        _ => None,
    }
}

pub fn review_java_tls_workloads(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    use ds_domain::x509::java_tls::workloads::{ReviewRequest, MAX_REVIEW_REQUEST_BYTES};
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next() {
        None => false,
        Some(flag) if flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let request = ReviewRequest::decode(&guard.read_local_selection(MAX_REVIEW_REQUEST_BYTES)?)?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let review = catalog.review_java_tls_workloads(&report, &request).ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(java_workload_response(&review)?.to_string())
    }
}

pub(crate) fn java_workload_response(
    review: &ds_domain::x509::java_tls::workloads::Review,
) -> Option<Value> {
    Some(json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    }))
}

pub fn export_source(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let scan_run: u32 = args.next()?.to_str()?.parse().ok()?;
    if scan_run == 0 || args.next().is_some() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    String::from_utf8(
        catalog
            .export_x509_source(&report, scan_run)
            .ok()?
            .encode()?,
    )
    .ok()
}

pub fn review_workloads(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let report = RunId::parse(args.next()?.to_str()?)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "report" => false,
        _ => return None,
    };
    let mut through = None;
    let mut known_at = None;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--references-through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--known-at" if known_at.is_none() => known_at = Some(args.next()?.into_string().ok()?),
            _ => return None,
        }
    }
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
    let review = catalog
        .review_x509_workloads(&report, through, known_at.as_deref())
        .ok()?;
    if export {
        String::from_utf8(review.encode()?).ok()
    } else {
        Some(workload_review_response(&review)?.to_string())
    }
}

pub(crate) fn workload_review_response(review: &WorkloadReview) -> Option<Value> {
    Some(json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: review.report()?,
    }))
}

pub enum ProofComparison {
    VerifiedPath,
    Revocation,
    JavaTls,
    PostgresClient,
    ApacheTls,
    NginxTls,
}

pub fn compare_proofs(
    mut args: impl Iterator<Item = OsString>,
    replay: bool,
    kind: ProofComparison,
) -> Option<String> {
    let export = match args.next() {
        None => false,
        Some(flag) if !replay && flag == "--snapshot" && args.next().is_none() => true,
        _ => return None,
    };
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let pipe = guard.restrict_to_snapshot_pipe().ok()?;
    macro_rules! read_comparison {
        ($comparison:ty, $limit:expr) => {{
            let bytes = pipe.read($limit)?;
            let comparison = if replay {
                <$comparison>::decode(&bytes)?
            } else {
                <$comparison>::from_records(&bytes)?
            };
            if export {
                return String::from_utf8(comparison.encode()?).ok();
            }
            serde_json::to_string(&ds_sdk::Response {
                schema_version: ds_sdk::CONTRACT_VERSION,
                synthetic: true,
                result: comparison.report()?,
            })
            .ok()
        }};
    }
    match kind {
        ProofComparison::VerifiedPath => {
            use ds_domain::x509::workloads::comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
        ProofComparison::Revocation => {
            use ds_domain::x509::revocation_comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
        ProofComparison::JavaTls => {
            use ds_domain::x509::java_tls::workloads::comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
        ProofComparison::PostgresClient => {
            use ds_domain::x509::postgres_tls::comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
        ProofComparison::ApacheTls => {
            use ds_domain::x509::apache_tls::comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
        ProofComparison::NginxTls => {
            use ds_domain::x509::nginx_tls::comparison::{Comparison, MAX_BYTES};
            read_comparison!(Comparison, MAX_BYTES)
        }
    }
}

pub fn observe(mut args: impl Iterator<Item = OsString>, verify: bool) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed = args.next()?.into_string().ok()?;
    let time = evaluation_second(&observed)?;
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "inventory" if !verify => false,
        "report" if verify => false,
        _ => return None,
    };
    let separator = args.next()?;
    let allow_pkcs8 = verify && separator == "--allow-pkcs8-envelope";
    let bundle_start = if !verify && separator == "--bundle-page" {
        let start = args.next()?.to_str()?.parse().ok()?;
        Some(BundlePage::accepts_start(start).then_some(start)?)
    } else {
        None
    };
    let separator = if allow_pkcs8 || bundle_start.is_some() {
        args.next()?
    } else {
        separator
    };
    if separator != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let max_files = if bundle_start.is_some() { 1 } else { MAX_ITEMS };
    let mut selected = read_selection(&mut args, &cwd, max_files)?;
    let certificate_files = match args.next() {
        None => None,
        Some(separator) if verify && separator == "--" => {
            let count = selected.len();
            selected.extend(read_selection(&mut args, &cwd, MAX_ITEMS)?);
            if args.next().is_some() {
                return None;
            }
            Some(count)
        }
        _ => return None,
    };
    let paths = selected
        .iter()
        .map(|file| file.path.as_path())
        .collect::<Vec<_>>();
    let inputs = selected.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let (operation, context) = match (verify, certificate_files) {
        (true, Some(_)) => (
            if allow_pkcs8 {
                "verify-pem-crls"
            } else {
                "verify-crls"
            },
            guard.read_local_selection(MAX_RECORDED_POLICY_HEADER_BYTES)?,
        ),
        (true, None) => (
            if allow_pkcs8 { "verify-pem" } else { "verify" },
            guard.read_local_selection(MAX_RECORDED_POLICY_BYTES)?,
        ),
        (false, _) if bundle_start.is_some() => ("inventory-page", Vec::new()),
        (false, _) => ("inventory", Vec::new()),
    };
    let max_bundle = if bundle_start.is_some() {
        MAX_PEM_BUNDLE_BYTES
    } else {
        MAX_BUNDLE
    };
    let versions = source_versions(&guard, (&dir, &keys), &paths, max_bundle)?;
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .arg(operation)
        .arg(time.to_string())
        .args(certificate_files.map(|count| count.to_string()))
        .args(bundle_start.map(|start| start.to_string()))
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let ((capture, mut ordinals), reply) =
        versioned_worker_output(child, &versions, &context, MAX_REPLY, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            match certificate_files {
                Some(count) => catalog.check_occurrence_certificate_and_crl_inputs(
                    &run, &inputs, &versions, count, &observed,
                ),
                None if bundle_start.is_some() => {
                    catalog.check_occurrence_certificate_bundle(&run, &inputs, &versions, &observed)
                }
                None => {
                    catalog.check_occurrence_certificate_inputs(&run, &inputs, &versions, &observed)
                }
            }
            .ok()
        })?;
    if verify {
        let report: RecordedVerification = serde_json::from_slice(&reply).ok()?;
        let crl_files = certificate_files.map(|count| ordinals.split_off(count));
        return verified_output(report, capture, ordinals, crl_files, time, export);
    }
    let (report, page) = if let Some(start) = bundle_start {
        let report: RecordedInventoryPage = serde_json::from_slice(&reply).ok()?;
        (report.page.start == start).then_some(())?;
        (report.inventory, Some(report.page))
    } else {
        (serde_json::from_slice(&reply).ok()?, None)
    };
    let snapshot = recorded_inventory(report, capture, ordinals, time, page)?;
    if export {
        String::from_utf8(snapshot.encode()?).ok()
    } else {
        Some(inventory(&snapshot).to_string())
    }
}

fn recorded_inventory(
    report: RecordedInventory,
    capture: Capture,
    ordinals: Vec<u32>,
    time: i64,
    page: Option<BundlePage>,
) -> Option<X509Snapshot> {
    if ordinals.len() != report.unread_encrypted_safes.len() {
        return None;
    }
    let mut files = ordinals
        .iter()
        .copied()
        .zip(report.unread_encrypted_safes)
        .filter_map(|(ordinal, unread)| {
            Some(Pkcs12FileCoverage {
                ordinal,
                unread_encrypted_safes: unread?,
            })
        })
        .collect::<Vec<_>>();
    files.sort_unstable_by_key(|file| file.ordinal);
    let mut sources = recorded_sources(capture, ordinals, report.file_members)?;
    sources.bundle_page = page;
    if files.is_empty() {
        X509Snapshot::new(time, report.certificates)?.with_recorded_sources(sources)
    } else {
        X509Snapshot::new_partial_pkcs12_inventory(
            time,
            report.certificates,
            Pkcs12Coverage::Recorded { files },
            Some(sources),
        )
    }
}

pub fn compare_request(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    enum Output {
        Report,
        Snapshot,
        Archive(RunId),
    }
    let (dir, keys) = catalog_dirs(&mut args)?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    let observed = args.next()?.into_string().ok()?;
    let at = evaluation_second(&observed)?;
    let output = match args.next()?.to_str()? {
        "snapshot" => Output::Snapshot,
        "report" => Output::Report,
        "archive" => Output::Archive(RunId::parse(args.next()?.to_str()?)?),
        _ => return None,
    };
    if args.next()? != "--" {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let selection: [SelectedFile; 2] = read_selection(&mut args, &cwd, 2)?.try_into().ok()?;
    if args.next().is_some() {
        return None;
    }
    let paths = selection.each_ref().map(|file| file.path.as_path());
    let inputs = selection.each_ref().map(SelectedFile::input);
    let guard = OfflineGuard::enter().ok()?;
    if matches!(output, Output::Snapshot) {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, MAX_REQUEST_FILE_BYTES)?;
    let child = Command::new("/proc/self/exe")
        .env_clear()
        .args([WORKER, "compare-request"])
        .arg(at.to_string())
        .args(paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (sources, reply) =
        versioned_worker_output(child, &versions, &[], MAX_REQUEST_COMPARISON_BYTES, || {
            let archive = matches!(output, Output::Archive(_));
            guard.restrict_catalog(&dir, &keys, archive).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            if archive && !catalog.supports_x509_request_archive().ok()? {
                return None;
            }
            catalog
                .check_occurrence_x509_request_inputs(&run, &inputs, &versions, &observed)
                .ok()
        })?;
    let report = RequestComparison::decode(&reply)?;
    if report.observed_at() != at {
        return None;
    }
    let comparison = report.with_recorded_sources(sources)?;
    match output {
        Output::Snapshot => String::from_utf8(comparison.encode()?).ok(),
        Output::Report => Some(request_response(&comparison).to_string()),
        Output::Archive(id) => {
            SqliteGraphCatalog::edit_existing(&guard, &dir, &keys, DOMAIN)
                .ok()?
                .put_x509_request_comparison(&id, &run, &comparison)
                .ok()?;
            Some(json!({"stored":true}).to_string())
        }
    }
}

pub(crate) fn request_response(comparison: &RequestComparison) -> Value {
    json!(ds_sdk::Response {
        schema_version: ds_sdk::CONTRACT_VERSION,
        synthetic: true,
        result: comparison,
    })
}

pub fn compare(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys) = catalog_dirs(&mut args)?;
    let earlier_run = RunId::parse(args.next()?.to_str()?)?;
    let earlier_at = args.next()?.into_string().ok()?;
    let later_run = RunId::parse(args.next()?.to_str()?)?;
    let later_at = args.next()?.into_string().ok()?;
    let at = [
        evaluation_second(&earlier_at)?,
        evaluation_second(&later_at)?,
    ];
    let export = match args.next()?.to_str()? {
        "snapshot" => true,
        "comparison" => false,
        _ => return None,
    };
    if at[0] >= at[1] || earlier_run == later_run {
        return None;
    }
    let starts = match args.next()?.to_str()? {
        "--" => None,
        "--bundle-pages" => {
            let starts = read_page_starts(&mut args)?;
            (args.next()? == "--").then_some(Some(starts))?
        }
        _ => return None,
    };
    let file_limit = if starts.is_some() { 1 } else { MAX_ITEMS };
    let byte_limit = if starts.is_some() {
        MAX_PEM_BUNDLE_BYTES
    } else {
        MAX_BUNDLE
    };
    let cwd = std::env::current_dir().ok()?;
    let mut args = args.peekable();
    let earlier = read_selection(&mut args, &cwd, file_limit)?;
    if args.next()? != "--" {
        return None;
    }
    let later = read_selection(&mut args, &cwd, file_limit)?;
    if args.next().is_some() {
        return None;
    }
    let (paths, indices) = index_capture_paths([&earlier, &later]);
    let first = earlier.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let second = later.iter().map(SelectedFile::input).collect::<Vec<_>>();
    let guard = OfflineGuard::enter().ok()?;
    if export {
        guard.require_snapshot_output().ok()?;
    }
    let versions = source_versions(&guard, (&dir, &keys), &paths, byte_limit)?;
    let selected_versions = indices
        .iter()
        .flatten()
        .map(|&index| &versions[index])
        .collect::<Vec<_>>();
    let mut command = Command::new("/proc/self/exe");
    command
        .env_clear()
        .args([
            WORKER,
            if starts.is_some() {
                "compare-pages"
            } else {
                "compare"
            },
        ])
        .args(at.map(|time| time.to_string()))
        .arg(serde_json::to_string(&indices).ok()?);
    if let Some(starts) = starts {
        command.args(starts.map(|start| start.to_string()));
    }
    let child = command
        .args(&paths)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let (approved, reply) =
        versioned_worker_output(child, &versions, &[], MAX_COMPARISON_REPLY, || {
            guard.restrict_catalog(&dir, &keys, false).ok()?;
            let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, DOMAIN, false).ok()?;
            let selection = [
                (&earlier_run, first.as_slice()),
                (&later_run, second.as_slice()),
            ];
            let times = [earlier_at.as_str(), later_at.as_str()];
            if starts.is_some() {
                catalog.check_occurrence_certificate_bundle_pair(
                    selection,
                    &selected_versions,
                    times,
                )
            } else {
                catalog.check_occurrence_certificate_pair(selection, &selected_versions, times)
            }
            .ok()
        })?;
    let report: RecordedComparison = serde_json::from_slice(&reply).ok()?;
    let [(a_capture, a_ordinals), (b_capture, b_ordinals)] = approved;
    let [a_members, b_members] = report.file_members;
    if report.comparison.observed_at() != at
        || report
            .bundle_pages
            .map(|pages| pages.map(|page| page.start))
            != starts
    {
        return None;
    }
    let mut earlier = recorded_sources(a_capture, a_ordinals, a_members)?;
    let mut later = recorded_sources(b_capture, b_ordinals, b_members)?;
    if let Some([first, second]) = report.bundle_pages {
        earlier.bundle_page = Some(first);
        later.bundle_page = Some(second);
    }
    let comparison = report.comparison.with_recorded_sources([earlier, later])?;
    if export {
        return String::from_utf8(comparison.encode()?).ok();
    }
    Some(
        json!(ds_sdk::Response {
            schema_version: ds_sdk::CONTRACT_VERSION,
            synthetic: true,
            result: comparison.view(),
        })
        .to_string(),
    )
}

fn read_page_starts(args: &mut impl Iterator<Item = OsString>) -> Option<[u16; 2]> {
    let starts = [
        args.next()?.to_str()?.parse().ok()?,
        args.next()?.to_str()?.parse().ok()?,
    ];
    starts
        .into_iter()
        .all(BundlePage::accepts_start)
        .then_some(starts)
}

fn recorded_sources(
    capture: Capture,
    ordinals: Vec<u32>,
    members: Vec<Vec<u8>>,
) -> Option<RecordedCertificateSources> {
    if ordinals.len() != members.len() {
        return None;
    }
    let files = ordinals
        .into_iter()
        .zip(members)
        .map(|(ordinal, certificates)| CertificateFile {
            ordinal,
            certificates,
        })
        .collect();
    Some(RecordedCertificateSources {
        capture,
        files,
        bundle_page: None,
    })
}

fn verified_output(
    report: RecordedVerification,
    capture: Capture,
    ordinals: Vec<u32>,
    crl_files: Option<Vec<u32>>,
    at: i64,
    export: bool,
) -> Option<String> {
    let sources = recorded_sources(capture, ordinals, report.file_members)?;
    if report.leaf >= sources.checked_certificate_count(at)? {
        return None;
    }
    let crl_selection = match (crl_files, report.crl_file_counts) {
        (Some(files), Some(counts)) if files.len() == counts.len() => Some((files, counts)),
        (None, None) => None,
        _ => return None,
    };
    let snapshot = match report.snapshot {
        Some(snapshot) if snapshot.observed_at() == at => {
            let snapshot = snapshot.with_recorded_sources(sources.clone())?;
            Some(match crl_selection {
                Some((files, counts)) => snapshot.with_recorded_crl_lists(files, counts)?,
                None => snapshot,
            })
        }
        Some(_) => return None,
        None => None,
    };
    match (&report.validation, snapshot.as_ref()) {
        (PathValidation::Verified { path }, Some(snapshot))
            if snapshot.verified_path().is_some_and(|verified| {
                verified.path == *path
                    && path.first() == Some(&report.leaf)
                    && verified.usage == report.usage
                    && verified.revocation_checked == report.revocation_checked
            }) => {}
        (PathValidation::Revoked, Some(snapshot))
            if report.revocation_checked
                && snapshot.revocation_report().is_some_and(|diagnostic| {
                    !diagnostic.verified
                        && diagnostic.evidence.path.first() == Some(&report.leaf)
                        && diagnostic.evidence.usage == report.usage
                }) => {}
        (PathValidation::Verified { .. }, _) | (_, Some(_)) => return None,
        _ => {}
    }
    if export {
        return String::from_utf8(snapshot?.encode()?).ok();
    }
    let mut result = serde_json::to_value(report.validation).ok()?;
    result["observed_at"] = json!(instant(at)?);
    result["leaf"] = json!(report.leaf);
    result["recorded_sources"] = json!(sources);
    result["revocation_checked"] = json!(report.revocation_checked);
    if let Some(usage) = report.usage {
        result["usage"] = json!(usage);
    }
    if let Some(snapshot) = snapshot {
        if let Some(references) = snapshot.references() {
            result["declared_references"] = json!(references.count());
        }
        if let Some(evidence) = snapshot.revocation_evidence() {
            result["revocation_evidence"] = json!(evidence);
        }
        if let Some(files) = snapshot.recorded_crl_files() {
            result["recorded_crl_files"] = json!(files);
        }
    }
    Some(json!({"schema_version":1,"synthetic":true,"result":result}).to_string())
}

pub fn worker(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let operation = args.next()?;
    let operation = operation.to_str()?;
    let at = args.next()?.to_str()?.parse().ok()?;
    if operation == "inventory-page" {
        let start = args.next()?.to_str()?.parse().ok()?;
        let path = PathBuf::from(args.next()?);
        if args.next().is_some() || !path.is_absolute() || !BundlePage::accepts_start(start) {
            return None;
        }
        let guard = OfflineGuard::enter().ok()?;
        guard.require_snapshot_output().ok()?;
        let file = guard
            .restrict_to_versioned_local_file(&path, MAX_PEM_BUNDLE_BYTES)
            .ok()?;
        return serde_json::to_string(&inspect_recorded_pem_page(file, at, start)?).ok();
    }
    if operation == "compare-request" {
        let paths = [PathBuf::from(args.next()?), PathBuf::from(args.next()?)];
        if args.next().is_some() || paths.iter().any(|path| !path.is_absolute()) {
            return None;
        }
        let guard = OfflineGuard::enter().ok()?;
        guard.require_snapshot_output().ok()?;
        let files = guard
            .restrict_to_versioned_local_files(&paths, MAX_REQUEST_FILE_BYTES)
            .ok()?;
        return serde_json::to_string(&ds_pki::request::compare_recorded(files, at)?).ok();
    }
    let allow_pkcs8 = matches!(operation, "verify-pem" | "verify-pem-crls");
    let certificate_files = if matches!(operation, "verify-crls" | "verify-pem-crls") {
        Some(args.next()?.to_str()?.parse::<usize>().ok()?)
    } else {
        None
    };
    let pair = match operation {
        "inventory" | "verify" | "verify-crls" | "verify-pem" | "verify-pem-crls" => None,
        "compare" | "compare-pages" => {
            let later = args.next()?.to_str()?.parse().ok()?;
            let indices = args.next()?.into_string().ok()?;
            if indices.len() > MAX_FILE_INDEX_BYTES {
                return None;
            }
            let indices: [Vec<usize>; 2] = serde_json::from_str(&indices).ok()?;
            Some((later, indices))
        }
        _ => return None,
    };
    let starts = if operation == "compare-pages" {
        Some(read_page_starts(&mut args)?)
    } else {
        None
    };
    let limit = if starts.is_some() {
        2
    } else if pair.is_some() || certificate_files.is_some() {
        2 * MAX_ITEMS
    } else {
        MAX_ITEMS
    };
    let paths = args.map(PathBuf::from).take(limit + 1).collect::<Vec<_>>();
    if paths.len() > limit || paths.iter().any(|path| !path.is_absolute()) {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let byte_limit = if starts.is_some() {
        MAX_PEM_BUNDLE_BYTES
    } else {
        MAX_BUNDLE
    };
    let files = guard
        .restrict_to_versioned_local_files(&paths, byte_limit)
        .ok()?;
    if let Some((later, indices)) = pair {
        let selection = indices.each_ref().map(Vec::as_slice);
        let report = if let Some(starts) = starts {
            compare_recorded_pem_pages(files, selection, starts, [at, later])?
        } else {
            compare_recorded_certificates(files, selection, [at, later])?
        };
        serde_json::to_string(&report).ok()
    } else if allow_pkcs8 {
        serde_json::to_string(&verify_recorded_certificates_with_pkcs8_envelope(
            files,
            at,
            certificate_files,
        )?)
        .ok()
    } else if let Some(count) = certificate_files {
        serde_json::to_string(&verify_recorded_certificates_with_crls(files, at, count)?).ok()
    } else if operation == "verify" {
        serde_json::to_string(&verify_recorded_certificates(files, at)?).ok()
    } else {
        serde_json::to_string(&inspect_recorded_certificates(files, at)?).ok()
    }
}

pub(crate) fn inventory(snapshot: &X509Snapshot) -> Value {
    let mut result = json!({
        "certificates": snapshot.certificates(), "verified_path": snapshot.verified_path(),
    });
    if let Some(coverage) = snapshot.pkcs12_coverage() {
        result["pkcs12_coverage"] = json!(coverage);
    }
    if snapshot.verified_path().is_some() || snapshot.revocation_evidence().is_some() {
        if let Some(references) = snapshot.references() {
            result["references"] = json!(references);
        }
    }
    if let Some(evidence) = snapshot.revocation_evidence() {
        result["revocation_evidence"] = json!(evidence);
    }
    if let Some(sources) = snapshot.recorded_sources() {
        result["recorded_sources"] = json!(sources);
        if let Some(java) = snapshot.java_tls_stores() {
            let roles = [
                ("key_store", java.key_store),
                ("trust_store", java.trust_store),
            ]
            .into_iter()
            .filter_map(|(name, store)| {
                let store = store?;
                let coverage = snapshot.pkcs12_coverage();
                let certificates: Vec<_> = store
                    .certificate_positions_with_coverage(sources, coverage)
                    .map(|position| {
                        json!({
                            "locator": position.locator_id(), "certificate": position.certificate,
                        })
                    })
                    .collect();
                let mut role = json!({"target": store, "certificates": certificates});
                if let Some(unread) = coverage
                    .and_then(|coverage| coverage.unread_encrypted_safes_at(store.ordinal()?))
                {
                    role["unread_encrypted_safes"] = json!(unread);
                }
                Some((name.into(), role))
            })
            .collect::<serde_json::Map<_, _>>();
            result["java_tls_stores"] = json!({
                "configuration_ordinal": java.configuration_ordinal,
                "configuration_observed_at": java.observed_at,
                "inventory_observed_at": ds_domain::x509::instant(snapshot.observed_at()),
                "roles": roles,
            });
            if java.configuration_source() == "properties" {
                result["java_tls_stores"]["configuration_source"] =
                    json!(java.configuration_source());
            }
        }
    }
    if let Some(files) = snapshot.recorded_crl_files() {
        result["recorded_crl_files"] = json!(files);
    }
    json!({"schema_version":1,"synthetic":true,"result":result})
}
