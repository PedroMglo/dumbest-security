#![forbid(unsafe_code)]
//! Local metadata preview. Use synthetic data only.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod catalog;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    use ds_discovery::{denied, normalize, Limits};
    use std::{path::PathBuf, time::Duration};
    let error = |message: &'static str| {
        eprintln!("{}", serde_json::json!({"error":message}));
        std::process::ExitCode::FAILURE
    };
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        return error("invalid_command");
    };
    if cmd == "--help" && args.next().is_none() {
        println!(
            "Experimental offline metadata CLI. Synthetic inputs only.
  doctor
  profiles
  synthetic-format  (anonymous stdin pipe, up to 8192 bytes)
  synthetic-pki RFC3339 overview|catalog|find|plan|timeline|lineage|impact|impact-diff|review [QUERY_ARGS...]
  synthetic-pki-context RFC3339 QUERY [QUERY_ARGS...]  (JSON header line, then public bundle)
  watch SECONDS DIRECTORY [--save ABS_DIR KEY_DIR DOMAIN RUN_PREFIX]
  init-key KEY_DIR
  assign ABS_DIR KEY_DIR DOMAIN RUN OCC EVENT PRIOR ASSET VERSION EFFECTIVE_AT
  members ABS_DIR KEY_DIR DOMAIN ASSET RFC3339 [--through N] [--after N]
  identity-events ABS_DIR KEY_DIR DOMAIN [--through N] [--after N]
  annotate ABS_DIR KEY_DIR DOMAIN RUN OCC EVENT PRIOR OWNER PURPOSE STATE EFFECTIVE_AT
  events ABS_DIR KEY_DIR DOMAIN [AFTER_SEQUENCE]
  reviews ABS_DIR KEY_DIR DOMAIN RUN RFC3339 [--through N] [--after ORDINAL]
          [--owner ID] [--state pending|investigate|reviewed] [--profile ID]
          [--purpose unknown|service|personal|test|backup] [--requires-review true|false]
  history ABS_DIR KEY_DIR DOMAIN [AFTER_SEQUENCE]
  snapshot ABS_DIR KEY_DIR domain.synthetic RUN
  from-snapshot overview|catalog|identity|find|plan|timeline|lineage|impact|impact-diff|review [QUERY_ARGS...]
  coverage ABS_DIR KEY_DIR DOMAIN RUN
  trace ABS_DIR KEY_DIR DOMAIN RUN OCCURRENCE [AFTER_SEQUENCE]
  diff ABS_DIR KEY_DIR DOMAIN FIRST SECOND
  reconcile ABS_DIR KEY_DIR DOMAIN FIRST SECOND [--profile ID] [--after CURSOR]
            [--status metadata_equal|metadata_changed|only_in_first|only_in_second|unknown_in_first|unknown_in_second]
  verify ABS_DIR KEY_DIR DOMAIN
  copy ABS_DIR KEY_DIR DOMAIN NEW_DIR NEW_KEY_DIR
  scan [--plan | --summary | --snapshot] [--save ABS_DIR KEY_DIR DOMAIN RUN] [--no-recursive]
       [--progress] [--max-candidates N] [--max-bytes N] [--max-entries N] [--max-depth N] [--max-seconds S] [--] TARGET...
  overview ABS_DIR KEY_DIR DOMAIN RUN
  catalog ABS_DIR KEY_DIR DOMAIN RUN [AFTER_ID]
  identity ABS_DIR KEY_DIR DOMAIN RUN OCCURRENCE
  find ABS_DIR KEY_DIR DOMAIN RUN PREFIX [AFTER_ID]
  plan ABS_DIR KEY_DIR DOMAIN RUN NODE remove-file|rotate|replace-certificate|revoke-certificate
  timeline ABS_DIR KEY_DIR DOMAIN RUN NODE START END [--known-at RFC3339]
  lineage ABS_DIR KEY_DIR DOMAIN RUN NODE [--as-of RFC3339]
  impact ABS_DIR KEY_DIR DOMAIN RUN NODE [--as-of RFC3339 [--known-at RFC3339]]
  impact-diff ABS_DIR KEY_DIR DOMAIN RUN NODE START END [--known-at RFC3339]
  review ABS_DIR KEY_DIR DOMAIN RUN RFC3339
  demo overview|catalog|identity|find|plan|timeline|lineage|impact|impact-diff|review [QUERY_ARGS...]

Scan and plan include sensitive reversible paths. Use scan --summary to omit them.
Use a dedicated local directory with mode 0700. Plans cannot save snapshots.
Exit 0 for success, 2 for incomplete scans, 1 for refusal or error."
        );
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "doctor" {
        if args.next().is_some() {
            return error("invalid_command");
        }
        let Ok(abi) = ds_isolation::check_worker() else {
            return error("worker_isolation_unavailable");
        };
        println!(
            "{}",
            serde_json::json!({"landlock_abi":abi,"directory_open_denied":true,"ipv4_socket_denied":true,"content_scanning_enabled":false})
        );
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "init-key" {
        let Some(dir) = args.next() else {
            return error("invalid_key_request");
        };
        if args.next().is_some() {
            return error("invalid_key_request");
        }
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        if ds_storage::graph::init_key(&guard, std::path::Path::new(&dir)).is_err() {
            return error("key_init_failed");
        }
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "watch" {
        use ds_discovery::watch::{follow_reports, End, MAX_PASSES};
        use std::io::Write;
        let Some(seconds) = args.next().and_then(|n| n.to_str()?.parse().ok()) else {
            return error("invalid_watch");
        };
        let Some(path) = args.next().map(PathBuf::from) else {
            return error("invalid_watch");
        };
        let save = match args.next() {
            None => None,
            Some(flag) if flag == "--save" => {
                let Some(selection) = catalog::Selection::parse(&mut args) else {
                    return error("invalid_catalog_request");
                };
                if args.next().is_some() || selection.watch_run(MAX_PASSES).is_none() {
                    return error("invalid_catalog_request");
                }
                if !selection.separate(std::slice::from_ref(&path)) {
                    return error("unsafe_catalog_scope");
                }
                Some(selection)
            }
            _ => return error("invalid_watch"),
        };
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let Ok(cwd) = std::env::current_dir() else {
            return error("invalid_working_directory");
        };
        let roots = normalize(&path, &cwd).filter(|p| !denied(p));
        if guard
            .restrict_scan(roots, save.as_ref().map(catalog::Selection::directories))
            .is_err()
        {
            return error("scan_isolation_unavailable");
        }
        let Ok(cancel) = ds_isolation::cancellation_flag() else {
            return error("cancellation_unavailable");
        };
        let mut output = std::io::stdout().lock();
        let result = follow_reports(&guard, &path, seconds, cancel, |event, report, started| {
            let mut row = serde_json::json!({"schema_version":1,"update":event});
            if let Some(base) = &save {
                row["saved_run"] = if event.changed_during_scan {
                    serde_json::Value::Null
                } else {
                    let (selection, id) = base
                        .watch_run(event.pass)
                        .ok_or(std::io::ErrorKind::InvalidInput)?;
                    let started = chrono::DateTime::<chrono::Utc>::from(started).to_rfc3339();
                    selection
                        .save(&guard, report, &started, std::slice::from_ref(&path), true)
                        .map_err(std::io::Error::other)?;
                    serde_json::json!(id)
                };
            }
            writeln!(output, "{row}")?;
            output.flush()
        });
        let Ok(end) = result else {
            return error("watch_refused");
        };
        if writeln!(
            output,
            "{}",
            serde_json::json!({"schema_version":1,"end":end})
        )
        .is_err()
        {
            return error("serialization_failed");
        }
        return if end == End::Elapsed {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::from(2)
        };
    }
    if cmd == "profiles" {
        if args.next().is_some() {
            return error("unexpected_profiles_argument");
        }
        let Ok(_guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        println!(
            "{}",
            serde_json::json!({
                "registry_version": ds_discovery::profiles::REGISTRY_VERSION,
                "detection_mode": "path_metadata_only",
                "content_parsers_enabled": false,
                "unknown_is_not_clean": true,
                "profiles": ds_discovery::profiles::PROFILES
            })
        );
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "synthetic-format" {
        use ds_discovery::formats::{classify_synthetic_pipe, RULE_VERSION};
        if args.next().is_some() {
            return error("invalid_format_request");
        }
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let Some(hint) = guard
            .restrict_to_snapshot_pipe()
            .ok()
            .and_then(classify_synthetic_pipe)
        else {
            return error("format_input_refused");
        };
        println!(
            "{}",
            serde_json::json!({"rule_version": RULE_VERSION, "hint": hint})
        );
        return std::process::ExitCode::SUCCESS;
    }
    if let Some(
        command @ ("assign"
        | "members"
        | "identity-events"
        | "overview"
        | "reconcile"
        | "timeline"
        | "events"
        | "annotate"
        | "reviews"
        | "from-snapshot"
        | "snapshot"
        | "identity"
        | "trace"
        | "plan"
        | "find"
        | "catalog"
        | "lineage"
        | "review"
        | "impact"
        | "impact-diff"
        | "demo"
        | "synthetic-pki"
        | "synthetic-pki-context"
        | "verify"
        | "copy"
        | "coverage"
        | "history"
        | "diff"),
    ) = cmd.to_str()
    {
        let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
            return error("offline_guard_unavailable");
        };
        let Some(result) = catalog::query(&guard, command, args) else {
            return error("query_failed");
        };
        println!("{result}");
        return std::process::ExitCode::SUCCESS;
    }
    if cmd != "scan" {
        return error("invalid_command");
    }
    let mut progress = false;
    let mut snapshot = false;
    let mut summary = false;
    let mut save = None;
    let mut plan = false;
    let mut recursive = true;
    let mut limits = Limits::default();
    let mut targets = Vec::new();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal {
            targets.push(PathBuf::from(arg));
            continue;
        }
        match arg.to_str() {
            Some("--") => literal = true,
            Some("--save") if save.is_none() => {
                save = catalog::Selection::parse(&mut args);
                if save.is_none() {
                    return error("invalid_catalog_request");
                }
            }
            Some("--progress") => progress = true,
            Some("--max-candidates") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.candidates = n,
                None => return error("invalid_limits"),
            },
            Some("--max-bytes") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.logical_bytes = n,
                None => return error("invalid_limits"),
            },
            Some("--snapshot") => snapshot = true,
            Some("--summary") => summary = true,
            Some("--plan") => plan = true,
            Some("--no-recursive") => recursive = false,
            Some("--max-entries") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.entries = n,
                None => return error("invalid_limits"),
            },
            Some("--max-depth") => match args.next().and_then(|x| x.to_str()?.parse().ok()) {
                Some(n) => limits.depth = n,
                None => return error("invalid_limits"),
            },
            Some("--max-seconds") => {
                match args.next().and_then(|x| {
                    x.to_str()?
                        .parse::<f64>()
                        .ok()
                        .and_then(|v| Duration::try_from_secs_f64(v).ok())
                }) {
                    Some(n) => limits.time = n,
                    None => return error("invalid_limits"),
                }
            }
            Some(s) if s.starts_with('-') => return error("unknown_argument"),
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    if (snapshot && (save.is_some() || plan || summary))
        || (plan && (save.is_some() || summary || progress))
        || targets.is_empty()
        || !limits.valid()
        || targets.len() > 1024
    {
        return error("invalid_scan_request");
    }
    let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
        return error("offline_guard_unavailable");
    };
    if save.is_some() || snapshot {
        limits.candidates = limits.candidates.min(ds_domain::snapshot::MAX_PROFILES);
    }
    if save
        .as_ref()
        .is_some_and(|selection| !selection.separate(&targets))
    {
        return error("unsafe_catalog_scope");
    }
    if plan {
        let Ok(cwd) = std::env::current_dir() else {
            return error("invalid_working_directory");
        };
        use std::os::unix::ffi::OsStrExt;
        targets.sort_by_cached_key(|t| normalize(t, &cwd).unwrap_or_else(|| t.clone()));
        targets.dedup_by(|a, b| {
            normalize(a, &cwd).unwrap_or_else(|| a.clone())
                == normalize(b, &cwd).unwrap_or_else(|| b.clone())
        });
        let records: Vec<_> = targets.iter().map(|t| {
            let path = normalize(t,&cwd);
            serde_json::json!({
                "path_hex": ds_domain::path_hex(path.as_ref().unwrap_or(t).as_os_str().as_bytes()),
                "allowed_by_path_policy": path.as_ref().is_some_and(|p| !denied(p) && guard.mounts().permits(p))
            })
        }).collect();
        println!(
            "{}",
            serde_json::json!({"mode":"plan","recursive":recursive,
            "max_candidates":limits.candidates,"max_bytes":limits.logical_bytes,"max_entries":limits.entries,"max_depth":limits.depth,
            "max_seconds":limits.time.as_secs_f64(),"targets":records})
        );
        return std::process::ExitCode::SUCCESS;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return error("invalid_working_directory");
    };
    let roots = targets
        .iter()
        .filter_map(|p| normalize(p, &cwd))
        .filter(|p| !denied(p));
    match guard.restrict_scan(roots, save.as_ref().map(catalog::Selection::directories)) {
        Ok(()) => {}
        Err(ds_isolation::GuardError::MountPolicy) => return error("catalog_unavailable"),
        Err(_) => return error("scan_isolation_unavailable"),
    }
    let Ok(cancel) = ds_isolation::cancellation_flag() else {
        return error("cancellation_unavailable");
    };
    let start = catalog::now();
    let mut report_progress = |p: ds_discovery::Progress| {
        if progress {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr().lock(),
                "{}",
                serde_json::json!({"progress":p})
            );
        }
    };
    match ds_discovery::scan_with_progress(
        &guard,
        &targets,
        recursive,
        limits,
        cancel,
        &mut report_progress,
    ) {
        Ok(report) => {
            if !report.structurally_valid() {
                return error("invalid_report");
            }
            if let Some(selection) = save {
                if let Err(message) = selection.save(&guard, &report, &start, &targets, recursive) {
                    return error(message);
                }
            }
            if snapshot {
                let Some(projection) = catalog::snapshot(&report, &start) else {
                    return error("invalid_snapshot");
                };
                if serde_json::to_writer(std::io::stdout().lock(), &projection).is_err() {
                    return error("serialization_failed");
                }
                println!();
            } else if summary {
                let Some(record) = ds_domain::coverage::Summary::from_scan(&report) else {
                    return error("invalid_summary");
                };
                if serde_json::to_writer(std::io::stdout().lock(), &record).is_err() {
                    return error("serialization_failed");
                }
                println!();
            } else if serde_json::to_writer(std::io::stdout().lock(), &report).is_err() {
                return error("serialization_failed");
            } else {
                println!();
            }
            std::process::ExitCode::from(if report.complete_within_requested_scope {
                0
            } else {
                2
            })
        }
        Err(_) => error("scan_failed"),
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() -> std::process::ExitCode {
    eprintln!("offline_guard_unavailable");
    std::process::ExitCode::FAILURE
}
