//! Save a metadata capture before starting confined content observations.
use super::{
    catalog_location, empty_routes, prepare_selection_with_input, process_all, resolve_again,
    stopped_before_batches, OfflineGuard, Registry, Reply, Request, ResolvedPendingFormats,
    SqliteGraphCatalog, WorkerFailure, DOMAIN, MAX_CAPTURE_REPLY,
};
use crate::catalog::now;
use ds_domain::{
    coverage::{CoverageReader, ScanScope, Summary},
    file_objects::FileObjectCapture,
    RunId, ScanReport,
};
use serde_json::json;
use std::{
    ffi::OsString,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

pub const WORKER: &str = "__prepare-format-capture";
pub const METADATA_WORKER: &str = "__prepare-metadata-capture";
pub(super) const MAX_REPLY: usize = MAX_CAPTURE_REPLY + 8192;
type PreparedCapture = (Summary, bool, Option<ResolvedPendingFormats>);

pub(super) fn parse(
    mut args: impl Iterator<Item = OsString>,
    metadata_only: bool,
) -> Option<(Request, Option<Registry>, String)> {
    let (dir, keys, domain) = catalog_location(&mut args)?;
    if domain != DOMAIN && !metadata_only {
        return None;
    }
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let (request, registry) = Request::selection(dir, keys, scan, args, true)?;
    Some((request, registry, domain))
}

pub fn worker(args: impl Iterator<Item = OsString>, metadata_only: bool) -> Option<String> {
    let guard = OfflineGuard::enter().ok()?;
    guard.require_snapshot_output().ok()?;
    let (request, registry, domain) = if metadata_only {
        let input = guard.read_local_selection(ds_discovery::partitions::MAX_PLAN_ENTRY_BYTES)?;
        let entry = String::from_utf8(input).ok()?;
        parse(args.chain(["--partition-json".into(), entry.into()]), true)?
    } else {
        parse(args, false)?
    };
    if metadata_only
        && (request.after.is_some() || request.include_headers || request.profile.is_some())
    {
        return None;
    }
    let cancel = ds_isolation::cancellation_flag().ok()?;
    let boot_id = guard.file_object_boot_id()?;
    guard
        .restrict_scan(
            request.enumeration_roots(),
            Some((&request.dir, &request.keys)),
        )
        .ok()?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    let mut catalog = if request.after.is_some() {
        SqliteGraphCatalog::edit_existing(&guard, &request.dir, &request.keys, &domain)
    } else {
        SqliteGraphCatalog::local(&guard, &request.dir, &request.keys, &domain, true)
    }
    .ok()?;
    if !metadata_only {
        catalog.require_occurrence_formats().ok()?;
        if request.include_headers {
            catalog.require_occurrence_headers().ok()?;
        }
    }

    let existing = if metadata_only {
        catalog.tracked_partition_coverage(&request.scan, &request.roots, request.scope)
    } else {
        catalog.coverage(&request.scan)
    }
    .ok()?;
    let prepared = if let Some(summary) = existing {
        if registry.is_some_and(|registry| registry.version() != summary.profile_registry_version) {
            return None;
        }
        let routing = if metadata_only {
            None
        } else {
            let plan = request.plan(&catalog)?;
            drop(catalog);
            resolve_again(&request, &guard, plan, boot_id, cancel)
        };
        (summary, true, routing)
    } else {
        if request.after.is_some() {
            return None;
        }
        let registry = registry.unwrap_or_default();
        if request
            .profile
            .is_some_and(|profile| !profile.available_in(registry.version()))
        {
            return None;
        }
        let start = now();
        let (report, capture) = request.metadata(&guard, registry, boot_id, cancel)?;
        let summary = Summary::from_scan(&report)?;
        save_capture(
            &request,
            &mut catalog,
            &report,
            &capture,
            &domain,
            &start,
            cancel,
        )?;
        let routing = if metadata_only {
            None
        } else {
            route_saved_capture(&request, &catalog, &report, &capture, cancel)
        };
        (summary, false, routing)
    };
    let reply = serde_json::to_string(&prepared).ok()?;
    (reply.len() <= MAX_REPLY).then_some(reply)
}

pub(super) fn save_and_route(
    request: &Request,
    catalog: &mut SqliteGraphCatalog,
    report: &ScanReport,
    capture: &FileObjectCapture,
    start: &str,
    cancel: &AtomicBool,
) -> Option<Option<ResolvedPendingFormats>> {
    save_capture(request, catalog, report, capture, DOMAIN, start, cancel)?;
    Some(route_saved_capture(
        request, catalog, report, capture, cancel,
    ))
}

fn save_capture(
    request: &Request,
    catalog: &mut SqliteGraphCatalog,
    report: &ScanReport,
    capture: &FileObjectCapture,
    domain: &str,
    start: &str,
    cancel: &AtomicBool,
) -> Option<()> {
    let graph = ds_discovery::projection::snapshot(report, domain, start, &now()).ok()?;
    if cancel.load(Ordering::Relaxed) {
        return None;
    }
    catalog
        .record_scan_with_file_objects(
            &request.scan,
            &graph,
            report,
            &request.roots,
            request.scope,
            Some(capture),
        )
        .ok()?;
    Some(())
}

fn route_saved_capture(
    request: &Request,
    catalog: &SqliteGraphCatalog,
    report: &ScanReport,
    capture: &FileObjectCapture,
    cancel: &AtomicBool,
) -> Option<ResolvedPendingFormats> {
    request.plan(catalog).and_then(|plan| {
        if cancel.load(Ordering::Relaxed) {
            None
        } else if plan.is_empty() {
            Some(empty_routes())
        } else {
            plan.resolve(report, capture).ok()
        }
    })
}

fn batch_arguments(request: &Request) -> Vec<OsString> {
    let mut args = vec![
        request.dir.clone().into_os_string(),
        request.keys.clone().into_os_string(),
        DOMAIN.into(),
        request.scan.as_str().into(),
        now().into(),
        request.prefix.as_str().into(),
        "--all".into(),
        "--limit".into(),
        request.limit.to_string().into(),
    ];
    if let Some(after) = request.after {
        args.extend([OsString::from("--after"), after.to_string().into()]);
    }
    if request.scope == ScanScope::Shallow {
        args.push("--no-recursive".into());
    }
    if request.include_headers {
        args.push("--with-headers".into());
    }
    if let Some(profile) = request.profile {
        args.extend([OsString::from("--profile"), profile.label().into()]);
    }
    if let Some(partition) = &request.partition {
        args.extend([OsString::from("--partition-json"), partition.clone()]);
    } else {
        args.push("--".into());
        args.extend(request.roots.iter().map(|root| root.as_os_str().to_owned()));
    }
    args
}

pub fn run(args: impl Iterator<Item = OsString>) -> Option<Reply> {
    let args = args.collect::<Vec<_>>();
    let _guard = OfflineGuard::enter().ok()?;
    let cancel = ds_isolation::cancellation_flag().ok()?;
    execute(&args, cancel, false).ok()
}

pub(super) fn execute(
    args: &[OsString],
    cancel: &AtomicBool,
    metadata_only: bool,
) -> Result<Reply, WorkerFailure> {
    let (request, _, _) =
        parse(args.iter().cloned(), metadata_only).ok_or(WorkerFailure::InvalidRequest)?;
    let output = if metadata_only {
        let entry = request
            .partition
            .as_ref()
            .ok_or(WorkerFailure::InvalidRequest)?;
        let index = args
            .iter()
            .position(|arg| arg == "--partition-json")
            .ok_or(WorkerFailure::InvalidRequest)?;
        let mut worker_args = args.to_vec();
        worker_args.drain(index..index + 2);
        prepare_selection_with_input(
            METADATA_WORKER,
            &worker_args,
            Some(entry.as_encoded_bytes()),
            MAX_REPLY,
        )
    } else {
        prepare_selection_with_input(WORKER, args, None, MAX_REPLY)
    };
    let output = match output {
        Ok(output) => output,
        Err(_) if cancel.load(Ordering::Relaxed) => {
            return Ok(Reply {
                output: json!({"capture":null,
                "observation":stopped_before_batches(&request, "cancelled").output}),
                partial: true,
            })
        }
        Err(error) => return Err(error),
    };
    let (summary, reused, routing): PreparedCapture =
        serde_json::from_slice(&output).map_err(|_| WorkerFailure::InvalidReply)?;
    if !summary.valid() {
        return Err(WorkerFailure::InvalidReply);
    }
    if metadata_only {
        if routing.is_some() {
            return Err(WorkerFailure::InvalidReply);
        }
        return Ok(Reply {
            partial: !summary.complete_within_requested_scope,
            output: json!({"capture":{"coverage":summary,"reused":reused},
                "observation":{"status":"not_requested","items":[]}}),
        });
    }
    let observation = observe_prepared(&request, &summary, routing, cancel, None)
        .ok_or(WorkerFailure::InvalidReply)?;
    Ok(Reply {
        output: json!({"capture":{"coverage":summary,"reused":reused},"observation":observation.output}),
        partial: observation.partial,
    })
}

pub(super) fn observe_prepared(
    request: &Request,
    summary: &Summary,
    routing: Option<ResolvedPendingFormats>,
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    let observation = match routing {
        _ if cancel.load(Ordering::Relaxed) => stopped_before_batches(request, "cancelled"),
        None => stopped_before_batches(request, "preparation_refused"),
        Some(routing) => {
            if routing
                .items
                .iter()
                .any(|row| u64::from(row.ordinal) >= summary.unique_candidates)
            {
                return None;
            }
            process_all(
                &batch_arguments(request),
                request,
                routing,
                cancel,
                deadline,
            )?
        }
    };
    Some(Reply {
        output: observation.output,
        partial: !summary.complete_within_requested_scope || observation.partial,
    })
}

pub(super) fn observe_saved_partition(
    args: &[OsString],
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Option<Reply> {
    let (request, _, _) = parse(args.iter().cloned(), false)?;
    let mut args = batch_arguments(&request);
    args.extend([
        OsString::from("--max-entries"),
        request.limits.entries.to_string().into(),
    ]);
    super::observe_all(&args, &request, cancel, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::snapshot::Profile;

    #[test]
    fn capture_profile_is_kept_in_the_verified_batch_request() {
        let args = [
            "/synthetic/catalog",
            "/synthetic/keys",
            DOMAIN,
            "scan",
            "report",
            "--profile",
            "unprofiled-file",
            "--profile-registry",
            "5",
            "--",
            "/synthetic/source",
        ];
        let (request, _, _) = parse(args.map(OsString::from).into_iter(), false).unwrap();
        assert_eq!(request.profile, Some(Profile::UnprofiledFile));
        let (batch, _) = Request::parse(batch_arguments(&request).into_iter()).unwrap();
        assert_eq!(request.profile, batch.profile);
        assert_eq!(request.scope, batch.scope);
        assert_eq!(request.roots, batch.roots);
        assert_eq!(
            batch.observation_receipt(json!({}))["profile"],
            "unprofiled-file"
        );
        let mut incompatible = args;
        incompatible[8] = "3";
        assert!(parse(incompatible.map(OsString::from).into_iter(), false).is_none());
    }
}
