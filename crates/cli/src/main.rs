#![forbid(unsafe_code)]
//! Rust migration preview. Only synthetic tests until parity is reviewed.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() -> std::process::ExitCode {
    use ds_discovery::{denied, normalize, Limits};
    use std::{path::PathBuf, sync::atomic::AtomicBool, time::Duration};
    let error = |message: &'static str| {
        eprintln!("{}", serde_json::json!({"error":message}));
        std::process::ExitCode::FAILURE
    };
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        return error("expected_scan_or_profiles_command");
    };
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
    if cmd != "scan" {
        return error("expected_scan_or_profiles_command");
    }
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
                match args.next().and_then(|x| x.to_str()?.parse::<u64>().ok()) {
                    Some(n) => limits.time = Duration::from_secs(n),
                    None => return error("invalid_limits"),
                }
            }
            Some(s) if s.starts_with('-') => return error("unknown_argument"),
            _ => targets.push(PathBuf::from(arg)),
        }
    }
    if targets.is_empty() || !limits.valid() || targets.len() > 1024 {
        return error("invalid_scan_request");
    }
    let Ok(guard) = ds_isolation::OfflineGuard::enter() else {
        return error("offline_guard_unavailable");
    };
    if plan {
        let Ok(cwd) = std::env::current_dir() else {
            return error("invalid_working_directory");
        };
        use std::os::unix::ffi::OsStrExt;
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
            "max_entries":limits.entries,"max_depth":limits.depth,
            "max_seconds":limits.time.as_secs(),"targets":records})
        );
        return std::process::ExitCode::SUCCESS;
    }
    let cancel = AtomicBool::new(false);
    match ds_discovery::scan(&guard, &targets, recursive, limits, &cancel) {
        Ok(report) => {
            if !report.structurally_valid() {
                return error("invalid_report");
            }
            match serde_json::to_string(&report) {
                Ok(s) => println!("{s}"),
                Err(_) => return error("serialization_failed"),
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
