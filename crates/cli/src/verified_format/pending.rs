//! Reacquire pending tracked occurrences from repeated scan roots.
use super::{
    catalog_dirs, catalog_location, observe_selection, FormatRead, OccurrenceFormatRequest,
};
use ds_discovery::{
    denied, normalize, partitions, profiles::Registry, scan_with_file_object_capture, Limits,
    ScanOptions, MAX_SCAN_PATH_BYTES,
};
use ds_domain::{
    coverage::ScanScope,
    file_objects::FileObjectCapture,
    graph::timestamp,
    snapshot::{Profile, DOMAIN, MAX_PROFILES},
    RunId, ScanReport,
};
use ds_isolation::OfflineGuard;
use ds_storage::graph::{
    identities::{
        PendingFormatPlan, PendingFormatRoute, PendingFormatSelection, ResolvedPendingFormat,
        ResolvedPendingFormats, MAX_VERIFIED_FORMAT_BATCH,
    },
    SqliteGraphCatalog,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    io::{Read, Write},
    os::unix::{ffi::OsStringExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

pub const WORKER: &str = "__match-pending-formats";
pub const BATCH_WORKER: &str = "__observe-pending-format-batch";
pub mod capture;
pub mod capture_partitions;
pub mod coverage;
pub mod locate;
pub mod watch;
const MAX_PATH_HEX: usize = 32768;
const MAX_BATCH_FRAME: usize = MAX_VERIFIED_FORMAT_BATCH * (MAX_PATH_HEX + 128) + 128;
// Every matching path came from one scan with a shared raw path budget.
const MAX_CAPTURE_REPLY: usize = 2 * MAX_SCAN_PATH_BYTES + MAX_PROFILES * 128 + 128;
const MAX_BATCH_RECEIPT: usize = MAX_VERIFIED_FORMAT_BATCH * 21 + 2;

struct Request {
    dir: PathBuf,
    keys: PathBuf,
    scan: RunId,
    prefix: RunId,
    scope: ScanScope,
    partition: Option<OsString>,
    after: Option<u32>,
    limit: usize,
    all: bool,
    include_headers: bool,
    profile: Option<Profile>,
    limits: Limits,
    roots: Vec<PathBuf>,
}

impl Request {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<(Self, String)> {
        let (dir, keys) = catalog_dirs(&mut args)?;
        let scan = RunId::parse(args.next()?.to_str()?)?;
        let observed_at = args.next()?.into_string().ok()?;
        timestamp(&observed_at).ok()?.timestamp_nanos_opt()?;
        let (request, _) = Self::selection(dir, keys, scan, args, false)?;
        Some((request, observed_at))
    }

    fn selection(
        dir: PathBuf,
        keys: PathBuf,
        scan: RunId,
        mut args: impl Iterator<Item = OsString>,
        capture: bool,
    ) -> Option<(Self, Option<Registry>)> {
        let prefix = RunId::parse(args.next()?.to_str()?)?;
        RunId::parse(&format!("{}-00000", prefix.as_str()))?;
        let (mut recursive, mut after, mut limit, mut entries, mut all) =
            (true, None, None, None, capture);
        let mut registry = None;
        let mut include_headers = false;
        let mut profile = None;
        let mut partition = None;
        while let Some(flag) = args.next() {
            match flag.to_str()? {
                "--" => break,
                "--no-recursive" if recursive => recursive = false,
                "--partition-json" if partition.is_none() => {
                    let json = args.next()?;
                    let selection = partitions::decode_selection(json.as_encoded_bytes())?;
                    partition = Some((json, selection));
                }
                "--all" if !all => all = true,
                "--with-headers" if !include_headers => include_headers = true,
                "--profile" if profile.is_none() => {
                    profile = Some(Profile::parse(args.next()?.to_str()?)?);
                }
                "--after" if after.is_none() => after = Some(args.next()?.to_str()?.parse().ok()?),
                "--limit" if limit.is_none() => limit = Some(args.next()?.to_str()?.parse().ok()?),
                "--max-entries" if entries.is_none() => {
                    entries = Some(args.next()?.to_str()?.parse().ok()?)
                }
                "--profile-registry" if capture && registry.is_none() => {
                    registry = Some(crate::parse_profile_registry(&args.next()?)?);
                }
                _ => return None,
            }
        }
        let (scope, partition, supplied): (ScanScope, _, Vec<_>) = match partition {
            Some((json, selection)) => {
                if args.next().is_some() {
                    return None;
                }
                let scope = if selection.recursive {
                    recursive.into()
                } else {
                    ScanScope::Files
                };
                (scope, Some(json), selection.targets)
            }
            None => (
                recursive.into(),
                None,
                args.take(1025).map(PathBuf::from).collect(),
            ),
        };
        let limit = limit.unwrap_or(MAX_VERIFIED_FORMAT_BATCH);
        let defaults = Limits::default();
        let limits = Limits {
            entries: entries.unwrap_or(defaults.entries),
            candidates: MAX_PROFILES,
            depth: if scope == ScanScope::Files { 0 } else { 64 },
            ..defaults
        };
        if !(1..=MAX_VERIFIED_FORMAT_BATCH).contains(&limit)
            || registry.is_some_and(|registry| {
                profile.is_some_and(|profile| !profile.available_in(registry.version()))
            })
            || !limits.valid()
        {
            return None;
        }
        let roots = normalized_roots(&dir, &keys, supplied)?;
        Some((
            Self {
                dir,
                keys,
                scan,
                prefix,
                scope,
                partition,
                after,
                limit,
                all,
                include_headers,
                profile,
                limits,
                roots,
            },
            registry,
        ))
    }

    fn enumeration_roots(&self) -> impl Iterator<Item = PathBuf> + '_ {
        self.roots
            .iter()
            .filter(|_| self.scope != ScanScope::Files)
            .cloned()
    }

    fn selection_limit(&self) -> usize {
        if self.all {
            MAX_PROFILES
        } else {
            self.limit
        }
    }

    fn reply_limit(&self) -> usize {
        if self.all {
            MAX_CAPTURE_REPLY
        } else {
            MAX_BATCH_FRAME
        }
    }

    fn run(&self, ordinal: u32) -> Option<RunId> {
        RunId::parse(&format!("{}-{ordinal:05}", self.prefix.as_str()))
    }

    fn plan(&self, catalog: &SqliteGraphCatalog) -> Option<PendingFormatPlan> {
        catalog
            .plan_pending_format_selection(
                &self.scan,
                &self.roots,
                self.scope,
                PendingFormatSelection {
                    include_headers: self.include_headers,
                    profile: self.profile,
                    after: self.after,
                    limit: self.selection_limit(),
                },
            )
            .ok()
    }

    fn observation_receipt(&self, mut reply: Value) -> Value {
        if let Some(profile) = self.profile {
            reply["profile"] = json!(profile.label());
        }
        reply
    }

    fn metadata(
        &self,
        guard: &OfflineGuard,
        registry: Registry,
        boot_id: [u8; 36],
        cancel: &AtomicBool,
    ) -> Option<(ScanReport, FileObjectCapture)> {
        let options = ScanOptions {
            recursive: self.scope.recursive(),
            limits: self.limits,
            registry,
        };
        metadata(guard, &self.roots, options, boot_id, cancel)
    }
}

fn normalized_roots(dir: &Path, keys: &Path, supplied: Vec<PathBuf>) -> Option<Vec<PathBuf>> {
    if supplied.is_empty() || supplied.len() > 1024 {
        return None;
    }
    let cwd = std::env::current_dir().ok()?;
    let catalog_paths = [normalize(dir, &cwd)?, normalize(keys, &cwd)?];
    let mut roots = Vec::with_capacity(supplied.len());
    for root in supplied {
        let root = normalize(&root, &cwd)?;
        if denied(&root)
            || catalog_paths
                .iter()
                .any(|path| path.starts_with(&root) || root.starts_with(path))
        {
            return None;
        }
        roots.push(root);
    }
    roots.sort();
    roots.dedup();
    Some(roots)
}

fn metadata(
    guard: &OfflineGuard,
    roots: &[PathBuf],
    options: ScanOptions,
    boot_id: [u8; 36],
    cancel: &AtomicBool,
) -> Option<(ScanReport, FileObjectCapture)> {
    let captured =
        scan_with_file_object_capture(guard, roots, options, cancel, &mut |_| {}, boot_id).ok()?;
    (!cancel.load(Ordering::Relaxed)).then_some(captured)
}

pub fn worker(args: impl Iterator<Item = OsString>) -> Option<String> {
    let (request, _) = Request::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let boot_id = guard.file_object_boot_id()?;
    guard
        .restrict_scan_and_catalog_read(request.enumeration_roots(), &request.dir, &request.keys)
        .ok()?;
    let catalog =
        SqliteGraphCatalog::local(&guard, &request.dir, &request.keys, DOMAIN, false).ok()?;
    let plan = request.plan(&catalog)?;
    drop(catalog);
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let reply = resolve_again(&request, &guard, plan, boot_id, cancel)?;
    let json = serde_json::to_string(&reply).ok()?;
    (json.len() < request.reply_limit()).then_some(json)
}

fn empty_routes() -> ResolvedPendingFormats {
    ResolvedPendingFormats {
        metadata_complete: None,
        next_after: None,
        items: Vec::new(),
    }
}

fn resolve_again(
    request: &Request,
    guard: &OfflineGuard,
    plan: PendingFormatPlan,
    boot_id: [u8; 36],
    cancel: &AtomicBool,
) -> Option<ResolvedPendingFormats> {
    if plan.is_empty() {
        return Some(empty_routes());
    }
    let registry = Registry::from_version(plan.registry_version())?;
    let (report, capture) = request.metadata(guard, registry, boot_id, cancel)?;
    plan.resolve(&report, &capture).ok()
}

fn reacquire(args: &[OsString], request: &Request) -> Option<ResolvedPendingFormats> {
    let output = prepare_selection(WORKER, args, request.reply_limit())?;
    serde_json::from_slice(&output).ok()
}

fn prepare_selection(worker: &str, args: &[OsString], limit: usize) -> Option<Vec<u8>> {
    prepare_selection_with_input(worker, args, None, limit).ok()
}

#[derive(Debug)]
enum WorkerFailure {
    Launch,
    Input,
    Output,
    Oversize,
    Exit { code: i32 },
    Signal { signal: i32 },
    InvalidRequest,
    InvalidReply,
}

impl WorkerFailure {
    fn from_exit(status: std::process::ExitStatus) -> Self {
        if let Some(code) = status.code() {
            Self::Exit { code }
        } else if let Some(signal) = status.signal() {
            Self::Signal { signal }
        } else {
            Self::Output
        }
    }

    fn report(self) -> Value {
        let kind = match self {
            Self::Launch => "launch",
            Self::Input => "input",
            Self::Output => "output",
            Self::Oversize => "oversize",
            Self::Exit { code } => return json!({"kind":"exit","code":code}),
            Self::Signal { signal } => return json!({"kind":"signal","signal":signal}),
            Self::InvalidRequest => "invalid_request",
            Self::InvalidReply => "invalid_reply",
        };
        json!({"kind":kind})
    }
}

fn prepare_selection_with_input(
    worker: &str,
    args: &[OsString],
    input: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<u8>, WorkerFailure> {
    let mut child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(worker)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| WorkerFailure::Launch)?;
    if let Some(input) = input {
        let sent = child
            .stdin
            .take()
            .is_some_and(|mut pipe| pipe.write_all(input).is_ok());
        if !sent {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WorkerFailure::Input);
        }
    }
    receive_worker(&mut child, limit)
}

fn receive(child: &mut Child, limit: usize) -> Option<Vec<u8>> {
    receive_worker(child, limit).ok()
}

fn receive_worker(child: &mut Child, limit: usize) -> Result<Vec<u8>, WorkerFailure> {
    let result = (|| {
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(WorkerFailure::Output)?
            .take((limit + 1) as u64)
            .read_to_end(&mut output)
            .map_err(|_| WorkerFailure::Output)?;
        if output.len() > limit {
            return Err(WorkerFailure::Oversize);
        }
        let status = child.wait().map_err(|_| WorkerFailure::Output)?;
        if !status.success() {
            return Err(WorkerFailure::from_exit(status));
        }
        Ok(output)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn selected_path(encoded: &str, roots: &[PathBuf], scope: ScanScope) -> Option<PathBuf> {
    if encoded.len() > MAX_PATH_HEX || !encoded.len().is_multiple_of(2) {
        return None;
    }
    let bytes = encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
            (byte != 0).then_some(byte)
        })
        .collect::<Option<Vec<_>>>()?;
    let path = PathBuf::from(OsString::from_vec(bytes));
    let normalized = normalize(&path, Path::new("/"))?;
    if !path.is_absolute()
        || normalized.as_os_str() != path.as_os_str()
        || !roots.iter().any(|root| match scope {
            ScanScope::Files => path == *root,
            ScanScope::Shallow => path
                .strip_prefix(root)
                .is_ok_and(|suffix| suffix.components().count() <= 1),
            ScanScope::Tree => path.starts_with(root),
        })
    {
        return None;
    }
    Some(path)
}

fn valid_routes(request: &Request, routing: &ResolvedPendingFormats) -> bool {
    if routing.items.len() > request.selection_limit()
        || routing.metadata_complete.is_some() == routing.items.is_empty()
        || routing
            .items
            .windows(2)
            .any(|pair| pair[0].ordinal >= pair[1].ordinal)
        || routing.next_after.is_some_and(|after| {
            request.all
                || routing.items.len() != request.limit
                || routing.items.last().map(|item| item.ordinal) != Some(after)
        })
    {
        return false;
    }
    routing.items.iter().all(|row| {
        (row.ordinal as usize) < MAX_PROFILES
            && request.after.is_none_or(|after| row.ordinal > after)
            && row.route.path_hex().is_none_or(|encoded| {
                selected_path(encoded, &request.roots, request.scope).is_some()
            })
    })
}

fn first_unresolved(routing: &ResolvedPendingFormats) -> Option<u32> {
    routing
        .items
        .iter()
        .find(|row| row.route.path_hex().is_none())
        .map(|row| row.ordinal)
}

fn observe_batch(
    guard: &OfflineGuard,
    request: &Request,
    observed_at: &str,
    rows: &[ResolvedPendingFormat],
) -> Option<Vec<i64>> {
    if rows.len() > request.limit {
        return None;
    }
    let mut inputs = Vec::new();
    let mut previous = request.after;
    for row in rows {
        if row.ordinal as usize >= MAX_PROFILES
            || previous.is_some_and(|after| row.ordinal <= after)
        {
            return None;
        }
        previous = Some(row.ordinal);
        if let Some(encoded) = row.route.path_hex() {
            let occurrence = format!("occ.{:05}", row.ordinal);
            let run = request.run(row.ordinal)?;
            inputs.push((
                occurrence,
                run,
                selected_path(encoded, &request.roots, request.scope)?,
            ));
        }
    }
    if inputs.is_empty() {
        return Some(Vec::new());
    }
    let requests = inputs
        .iter()
        .map(|(occurrence, run, path)| OccurrenceFormatRequest {
            scan: &request.scan,
            occurrence,
            run,
            observed_at,
            path,
        })
        .collect::<Vec<_>>();
    let paths = requests
        .iter()
        .map(|request| request.path)
        .collect::<Vec<_>>();
    observe_selection(
        guard,
        (&request.dir, &request.keys),
        observed_at,
        &paths,
        if request.include_headers {
            FormatRead::Headers
        } else {
            FormatRead::Whole
        },
        |catalog, versions| {
            catalog
                .check_occurrence_format_inputs_for_profile(&requests, versions, request.profile)
                .ok()
        },
        |catalog, versions, snapshots| {
            catalog
                .record_pending_occurrence_formats_for_profile(
                    &requests,
                    versions,
                    snapshots,
                    request.profile,
                )
                .ok()
        },
    )
}

pub fn batch_worker(args: impl Iterator<Item = OsString>) -> Option<String> {
    let (request, observed_at) = Request::parse(args)?;
    if !request.all {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    // Let an active write finish when the terminal signals the process group.
    ds_isolation::cancellation_flag().ok()?;
    guard.require_snapshot_output().ok()?;
    let frame = guard.read_local_selection(MAX_BATCH_FRAME)?;
    let rows: Vec<ResolvedPendingFormat> = serde_json::from_slice(&frame).ok()?;
    let sequences = observe_batch(&guard, &request, &observed_at, &rows)?;
    serde_json::to_string(&sequences).ok()
}

fn run_batch(args: &[OsString], rows: &[ResolvedPendingFormat]) -> Option<Vec<i64>> {
    if rows.iter().all(|row| row.route.path_hex().is_none()) {
        return Some(Vec::new());
    }
    let frame = serde_json::to_vec(rows).ok()?;
    if frame.len() > MAX_BATCH_FRAME {
        return None;
    }
    let mut child = Command::new("/proc/self/exe")
        .env_clear()
        .arg(BATCH_WORKER)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(&frame).is_ok());
    if !sent {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    receive(&mut child, MAX_BATCH_RECEIPT).and_then(|reply| serde_json::from_slice(&reply).ok())
}

fn receipts(
    request: &Request,
    rows: &[ResolvedPendingFormat],
    sequences: Vec<i64>,
) -> Option<Vec<Value>> {
    let mut seen = BTreeSet::new();
    if sequences.len()
        != rows
            .iter()
            .filter(|row| row.route.path_hex().is_some())
            .count()
        || !sequences
            .iter()
            .all(|&sequence| sequence > 0 && seen.insert(sequence))
    {
        return None;
    }
    let mut sequences = sequences.into_iter();
    rows.iter().map(|row| {
        let occurrence = format!("occ.{:05}", row.ordinal);
        match row.route {
            PendingFormatRoute::Matched { .. } => {
                let run = request.run(row.ordinal)?;
                Some(json!({"occurrence":occurrence,"status":"observed","format_run":run.as_str(),"sequence":sequences.next()?}))
            }
            PendingFormatRoute::Unresolved(reason) => {
                Some(json!({"occurrence":occurrence,"status":"unresolved","reason":reason}))
            }
        }
    }).collect()
}

pub struct Reply {
    pub output: Value,
    pub partial: bool,
}

fn stopped_before_batches(request: &Request, status: &str) -> Reply {
    Reply {
        output: request
            .observation_receipt(json!({"status":status,"metadata_complete":null,"items":[],
            "processed_batches":0,"resume_after":request.after})),
        partial: true,
    }
}

fn observation_stop(cancel: &AtomicBool, deadline: Option<Instant>) -> Option<&'static str> {
    if cancel.load(Ordering::Relaxed) {
        Some("cancelled")
    } else {
        deadline
            .is_some_and(|end| Instant::now() >= end)
            .then_some("deadline")
    }
}

fn observe_all(
    args: &[OsString],
    request: &Request,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    if let Some(reason) = observation_stop(cancel, deadline) {
        return Some(stopped_before_batches(request, reason));
    }
    let Some(routing) = reacquire(args, request) else {
        return observation_stop(cancel, deadline)
            .map(|reason| stopped_before_batches(request, reason));
    };
    process_all(args, request, routing, cancel, deadline)
}

fn process_all(
    args: &[OsString],
    request: &Request,
    routing: ResolvedPendingFormats,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    if !valid_routes(request, &routing) {
        return None;
    }
    let unresolved = first_unresolved(&routing);
    let mut items = Vec::new();
    let mut checkpoint = request.after;
    let mut processed_batches = 0;
    let mut status = "completed";
    for batch in routing.items.chunks(request.limit) {
        if let Some(reason) = observation_stop(cancel, deadline) {
            status = reason;
            break;
        }
        let Some(accepted) =
            run_batch(args, batch).and_then(|sequences| receipts(request, batch, sequences))
        else {
            status = if cancel.load(Ordering::Relaxed) {
                "cancelled"
            } else {
                "batch_refused"
            };
            break;
        };
        items.extend(accepted);
        if let Some(last) = batch
            .iter()
            .rev()
            .find(|row| unresolved.is_none_or(|ordinal| row.ordinal < ordinal))
        {
            checkpoint = Some(last.ordinal);
        }
        processed_batches += 1;
    }
    let stopped = status != "completed";
    let partial = stopped || routing.metadata_complete == Some(false) || unresolved.is_some();
    Some(Reply {
        output: request.observation_receipt(
            json!({"status":status,"metadata_complete":routing.metadata_complete,
            "items":items,"processed_batches":processed_batches,
            "resume_after":checkpoint.filter(|_| stopped || unresolved.is_some())}),
        ),
        partial,
    })
}

pub fn observe(args: impl Iterator<Item = OsString>) -> Option<Reply> {
    let args = args.collect::<Vec<_>>();
    let (request, observed_at) = Request::parse(args.iter().cloned())?;
    let guard = OfflineGuard::enter().ok()?;
    if request.all {
        return observe_all(
            &args,
            &request,
            ds_isolation::cancellation_flag().ok()?,
            None,
        );
    }
    let routing = reacquire(&args, &request)?;
    if !valid_routes(&request, &routing) {
        return None;
    }
    let items = receipts(
        &request,
        &routing.items,
        observe_batch(&guard, &request, &observed_at, &routing.items)?,
    )?;
    Some(Reply {
        output: request.observation_receipt(json!({"metadata_complete":routing.metadata_complete,"items":items,"next_after":routing.next_after})),
        partial: routing.metadata_complete == Some(false) || first_unresolved(&routing).is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_storage::graph::identities::PendingFormatUnresolved;

    #[test]
    fn worker_failures_distinguish_exit_codes_from_signals() {
        let exit = WorkerFailure::from_exit(std::process::ExitStatus::from_raw(1 << 8));
        assert_eq!(exit.report(), json!({"kind":"exit","code":1}));
        let signal = WorkerFailure::from_exit(std::process::ExitStatus::from_raw(libc::SIGKILL));
        assert_eq!(
            signal.report(),
            json!({"kind":"signal","signal":libc::SIGKILL})
        );
    }

    #[test]
    fn observation_deadline_preserves_the_last_confirmed_position() {
        let args: Vec<OsString> = [
            "/synthetic/catalog",
            "/synthetic/keys",
            DOMAIN,
            "scan",
            "2099-01-01T00:00:00Z",
            "report",
            "--all",
            "--after",
            "1",
            "--",
            "/synthetic/root",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let (request, _) = Request::parse(args.iter().cloned()).unwrap();
        let pending = ResolvedPendingFormats {
            metadata_complete: Some(true),
            next_after: None,
            items: vec![ResolvedPendingFormat {
                ordinal: 2,
                route: PendingFormatRoute::Unresolved(PendingFormatUnresolved::LocationNotObserved),
            }],
        };
        let reply = process_all(
            &args,
            &request,
            pending,
            &AtomicBool::new(false),
            Some(Instant::now()),
        )
        .unwrap();
        assert!(reply.partial);
        assert_eq!(reply.output["status"], "deadline");
        assert_eq!(reply.output["processed_batches"], 0);
        assert_eq!(reply.output["resume_after"], 1);
    }
}
