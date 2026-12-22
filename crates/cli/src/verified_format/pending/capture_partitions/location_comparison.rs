//! Resolve authenticated metadata plans to saved captures before comparing them.
use super::{
    catalog_location, read_bound_plan, receive, saved_metadata_page, OfflineGuard, Registry, Reply,
    RunId, Selection, SqliteGraphCatalog, BOUND_PLAN_OVERHEAD, MAX_PLAN_STREAM_BYTES, MAX_PREFIX,
};
use ds_domain::coverage::location_comparison::{
    Snapshot, MAX_COMPARED_PLANS, MAX_LOCATION_COVERAGE_CAPTURES,
};
use ds_storage::graph::partition_capture::PartitionBinding;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
};

pub const COMMAND: &str = "compare-partition-captures";
pub const WORKER: &str = "__bind-partition-comparison";
const SEPARATOR: &str = "\n--\n";

struct Request {
    dir: PathBuf,
    keys: PathBuf,
    domain: String,
    registry: Option<Registry>,
    plan_stream: bool,
    scans_through: Option<i64>,
    earlier: Vec<RunId>,
    later: Vec<RunId>,
}

impl Request {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let (dir, keys, domain) = catalog_location(&mut args)?;
        let mut args = args.peekable();
        let mut registry = None;
        let mut plan_stream = false;
        let mut scans_through = None;
        loop {
            match args.peek()?.to_str()? {
                "--profile-registry" if registry.is_none() => {
                    args.next();
                    registry = Some(crate::parse_profile_registry(&args.next()?)?);
                }
                "--plan-stream" if !plan_stream => {
                    args.next();
                    plan_stream = true;
                }
                "--scans-through" if scans_through.is_none() => {
                    args.next();
                    scans_through = Some(
                        args.next()?
                            .to_str()?
                            .parse::<i64>()
                            .ok()
                            .filter(|n| *n >= 0)?,
                    );
                }
                _ => break,
            }
        }
        let prefix = |raw: OsString| {
            RunId::parse(raw.to_str()?).filter(|run| run.as_str().len() <= MAX_PREFIX)
        };
        let earlier: Vec<_> = args
            .by_ref()
            .take(MAX_COMPARED_PLANS)
            .take_while(|raw| raw != "--")
            .map(prefix)
            .collect::<Option<_>>()?;
        let later: Vec<_> = args
            .take(MAX_COMPARED_PLANS)
            .map(prefix)
            .collect::<Option<_>>()?;
        let distinct: BTreeSet<_> = earlier.iter().chain(&later).map(RunId::as_str).collect();
        if earlier.is_empty()
            || later.is_empty()
            || earlier.len() + later.len() > MAX_COMPARED_PLANS
            || distinct.len() != earlier.len() + later.len()
        {
            return None;
        }
        Some(Self {
            dir,
            keys,
            domain,
            registry,
            plan_stream,
            scans_through,
            earlier,
            later,
        })
    }

    fn selection(&self, prefix: &RunId) -> Option<Selection> {
        let args = [
            self.dir.as_os_str().to_owned(),
            self.keys.as_os_str().to_owned(),
            self.domain.as_str().into(),
            prefix.as_str().into(),
            "--metadata-only".into(),
            "--review".into(),
        ];
        Selection::parse(
            args.into_iter()
                .chain(self.registry.into_iter().flat_map(|registry| {
                    [
                        "--profile-registry".into(),
                        registry.version().to_string().into(),
                    ]
                }))
                .chain(self.plan_stream.then(|| "--plan-stream".into())),
        )
    }

    fn open_catalog(&self, guard: &OfflineGuard) -> Option<SqliteGraphCatalog> {
        SqliteGraphCatalog::local(guard, &self.dir, &self.keys, &self.domain, false).ok()
    }
}

pub fn worker(args: impl Iterator<Item = OsString>) -> Option<String> {
    let request = Request::parse(args)?;
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    guard
        .restrict_catalog(&request.dir, &request.keys, false)
        .ok()?;
    let input = guard.read_local_selection(MAX_PLAN_STREAM_BYTES)?;
    let mut inputs = std::str::from_utf8(&input).ok()?.split(SEPARATOR);
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let catalog = request.open_catalog(&guard)?;
    let mut output = String::new();
    let mut registry = request.registry.map(Registry::version);
    for prefix in request.earlier.iter().chain(&request.later) {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let selection = request.selection(prefix)?;
        let input = inputs.next()?.as_bytes();
        let plans = selection.decode_plans(input)?;
        let canonical = selection.canonical_plans(&plans, input.len())?;
        registry = Some(
            catalog
                .bound_partition_registry(PartitionBinding {
                    prefix,
                    canonical_plan: canonical.as_bytes(),
                    profile_registry: registry,
                    stream: request.plan_stream,
                    metadata_only: true,
                    with_headers: false,
                })
                .ok()?,
        );
        if !output.is_empty() {
            output.push_str(SEPARATOR);
        }
        output.push_str(&canonical);
        if output.len() > MAX_PLAN_STREAM_BYTES {
            return None;
        }
    }
    if inputs.next().is_some() {
        return None;
    }
    Some(format!("{}\n{output}", registry?))
}

struct Cohort {
    scans: Vec<RunId>,
    incomplete_listings: usize,
}

fn resolve_cohort<'a>(
    request: &Request,
    prefixes: &[RunId],
    plans: &mut impl Iterator<Item = &'a str>,
    catalog: &SqliteGraphCatalog,
    scans_through: i64,
    cancel: &AtomicBool,
) -> Option<Cohort> {
    let mut scans = Vec::new();
    let mut incomplete_listings = 0;
    for prefix in prefixes {
        let selection = request.selection(prefix)?;
        let pages = selection.decode_plans(plans.next()?.as_bytes())?;
        incomplete_listings += usize::from(!pages.first()?.complete_directory_listing);
        let mut offset = 0;
        for page in &pages {
            let count = page.entries().len();
            if cancel.load(Ordering::Relaxed)
                || scans.len() + count > MAX_LOCATION_COVERAGE_CAPTURES
            {
                return None;
            }
            let saved = saved_metadata_page(
                &selection,
                page,
                offset,
                0..count,
                catalog,
                Some(scans_through),
            )?;
            for (index, row) in saved.into_iter().enumerate() {
                row.ok()??;
                scans.push(RunId::parse(&selection.scan_name(offset + index + 1))?);
            }
            offset += count;
        }
        if offset == 0 {
            return None;
        }
    }
    Some(Cohort {
        scans,
        incomplete_listings,
    })
}

pub fn run(args: impl Iterator<Item = OsString>) -> Option<Reply> {
    let args: Vec<_> = args.collect();
    let mut request = Request::parse(args.iter().cloned())?;
    let guard = OfflineGuard::enter().ok()?;
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let mut worker = Command::new("/proc/self/exe")
        .env_clear()
        .arg(WORKER)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let authenticated = receive(&mut worker, MAX_PLAN_STREAM_BYTES + BOUND_PLAN_OVERHEAD)?;
    let (registry, plans) = read_bound_plan(&authenticated)?;
    if request
        .registry
        .is_some_and(|requested| requested != registry)
    {
        return None;
    }
    request.registry = Some(registry);
    guard
        .restrict_catalog(&request.dir, &request.keys, false)
        .ok()?;
    let catalog = request.open_catalog(&guard)?;
    let scans_through = catalog
        .tracked_partition_watermark(request.scans_through)
        .ok()?;
    let mut plans = std::str::from_utf8(plans).ok()?.split(SEPARATOR);
    let earlier = resolve_cohort(
        &request,
        &request.earlier,
        &mut plans,
        &catalog,
        scans_through,
        cancel,
    )?;
    let later = resolve_cohort(
        &request,
        &request.later,
        &mut plans,
        &catalog,
        scans_through,
        cancel,
    )?;
    if plans.next().is_some() || cancel.load(Ordering::Relaxed) {
        return None;
    }
    drop(authenticated);
    let comparison = catalog
        .location_cohort_difference(&earlier.scans, &later.scans)
        .ok()?;
    let snapshot = Snapshot::new(
        scans_through,
        request.earlier.len(),
        earlier.incomplete_listings,
        request.later.len(),
        later.incomplete_listings,
        comparison,
    )?;
    Some(Reply {
        partial: snapshot.partial(),
        output: serde_json::to_value(snapshot).ok()?,
    })
}
