//! A bounded watch publishes durable scan captures before separate content workers run.
use super::{capture, OfflineGuard, Request, ResolvedPendingFormats, SqliteGraphCatalog, DOMAIN};
use crate::{catalog::Selection, parse_profile_registry};
use ds_discovery::{
    denied, normalize,
    profiles::Registry,
    watch::{follow_captures, End, Update, MAX_PASSES},
};
use ds_domain::RunId;
use serde_json::json;
use std::{
    ffi::OsString,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, ExitCode, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub const WORKER: &str = "__watch-format-inventory";
type InventoryFrame = (Update, Option<String>, Option<ResolvedPendingFormats>);

struct Options {
    seconds: u32,
    path: PathBuf,
    save: Option<Selection>,
    registry: Registry,
    record_moves: bool,
    observe: bool,
    include_headers: bool,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, &'static str> {
        let seconds = args
            .next()
            .and_then(|n| n.to_str()?.parse().ok())
            .filter(|seconds| (1..=60).contains(seconds))
            .ok_or("invalid_watch")?;
        let cwd = std::env::current_dir().map_err(|_| "invalid_working_directory")?;
        let root = args.next().ok_or("invalid_watch")?;
        let path = normalize(Path::new(&root), &cwd)
            .filter(|path| !denied(path))
            .ok_or("invalid_watch")?;
        let (mut save, mut registry) = (None, None);
        let (mut record_moves, mut observe, mut include_headers) = (false, false, false);
        while let Some(flag) = args.next() {
            match flag.to_str() {
                Some("--save") if save.is_none() => {
                    let selection = Selection::parse(&mut args).ok_or("invalid_catalog_request")?;
                    selection
                        .watch_run(MAX_PASSES)
                        .ok_or("invalid_catalog_request")?;
                    if !selection.separate(std::slice::from_ref(&path)) {
                        return Err("unsafe_catalog_scope");
                    }
                    save = Some(selection);
                }
                Some("--profile-registry") if registry.is_none() => {
                    registry = Some(
                        args.next()
                            .as_deref()
                            .and_then(parse_profile_registry)
                            .ok_or("invalid_profile_registry")?,
                    );
                }
                Some("--record-move-evidence") if !record_moves => record_moves = true,
                Some("--observe-formats") if !observe => observe = true,
                Some("--with-headers") if !include_headers => include_headers = true,
                _ => return Err("invalid_watch"),
            }
        }
        if (record_moves || observe) && save.is_none()
            || observe && !save.as_ref().is_some_and(Selection::is_synthetic)
            || include_headers && !observe
        {
            return Err("invalid_watch");
        }
        let options = Self {
            seconds,
            path,
            save,
            registry: registry.unwrap_or_default(),
            record_moves: record_moves || observe,
            observe,
            include_headers,
        };
        if observe {
            let (_, last) = options
                .save
                .as_ref()
                .and_then(|base| base.watch_run(MAX_PASSES))
                .ok_or("invalid_catalog_request")?;
            options.request(&last).ok_or("invalid_catalog_request")?;
        }
        Ok(options)
    }

    fn request(&self, id: &str) -> Option<Request> {
        let (dir, keys) = self.save.as_ref()?.directories();
        let mut args = vec![id.into()];
        if self.include_headers {
            args.push(OsString::from("--with-headers"));
        }
        args.extend([OsString::from("--"), self.path.as_os_str().to_owned()]);
        Request::selection(
            dir.to_owned(),
            keys.to_owned(),
            RunId::parse(id)?,
            args.into_iter(),
            true,
        )
        .map(|(request, _)| request)
    }
}

fn emit_line(output: &mut impl Write, value: &serde_json::Value) -> io::Result<()> {
    writeln!(output, "{value}")?;
    output.flush()
}

fn inventory(
    guard: &OfflineGuard,
    options: &Options,
    private: bool,
    cancel: &AtomicBool,
) -> Result<End, &'static str> {
    let control = if private {
        guard
            .require_snapshot_output()
            .map_err(|_| "watch_refused")?;
        Some(guard.watch_control().map_err(|_| "watch_refused")?)
    } else {
        None
    };
    let boot_id = if options.record_moves {
        Some(
            guard
                .file_object_boot_id()
                .ok_or("move_evidence_unavailable")?,
        )
    } else {
        None
    };
    guard
        .restrict_scan(
            [options.path.clone()],
            options.save.as_ref().map(Selection::directories),
        )
        .map_err(|_| "scan_isolation_unavailable")?;
    // Let an active content batch finish after the watch window closes.
    let control_deadline = Instant::now() + Duration::from_secs(u64::from(options.seconds) + 20);
    let mut output = io::stdout().lock();
    let end = follow_captures(
        guard,
        &options.path,
        options.seconds,
        cancel,
        options.registry,
        boot_id,
        |update, report, capture, started| {
            let interrupted = private && cancel.load(Ordering::Relaxed);
            let save = options
                .save
                .as_ref()
                .filter(|_| !update.changed_during_scan && !interrupted);
            let (saved, routes) = if let Some(base) = save {
                let (selection, id) = base
                    .watch_run(update.pass)
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let started = chrono::DateTime::<chrono::Utc>::from(started).to_rfc3339();
                if private {
                    let request = options.request(&id).ok_or(io::ErrorKind::InvalidInput)?;
                    let mut catalog =
                        SqliteGraphCatalog::local(guard, &request.dir, &request.keys, DOMAIN, true)
                            .map_err(|_| io::Error::other("catalog_unavailable"))?;
                    if request.include_headers {
                        catalog.require_occurrence_headers()
                    } else {
                        catalog.require_occurrence_formats()
                    }
                    .map_err(|_| io::Error::other("occurrence_formats_unavailable"))?;
                    let capture = capture.ok_or(io::ErrorKind::InvalidData)?;
                    match capture::save_and_route(
                        &request,
                        &mut catalog,
                        report,
                        capture,
                        &started,
                        cancel,
                    ) {
                        Some(routing) => (Some(id), routing),
                        None if cancel.load(Ordering::Relaxed) => (None, None),
                        None => return Err(io::Error::other("snapshot_write_failed")),
                    }
                } else {
                    selection
                        .save_scan(
                            guard,
                            report,
                            &started,
                            std::slice::from_ref(&options.path),
                            true,
                            capture,
                        )
                        .map_err(io::Error::other)?;
                    (Some(id), None)
                }
            } else {
                (None, None)
            };
            if let Some(control) = &control {
                serde_json::to_writer(&mut output, &(update, saved, routes))?;
                output.write_all(b"\n")?;
                output.flush()?;
                control.wait_for_ack(control_deadline)
            } else {
                let mut row = json!({"schema_version":1,"update":update});
                if options.save.is_some() {
                    row["saved_run"] = json!(saved);
                }
                emit_line(&mut output, &row)
            }
        },
    )
    .map_err(|_| "watch_refused")?;
    let terminal = if private {
        json!(end)
    } else {
        json!({"schema_version":1,"end":end})
    };
    emit_line(&mut output, &terminal).map_err(|_| "serialization_failed")?;
    Ok(end)
}

fn consume_inventory(
    child: &mut Child,
    options: &Options,
    cancel: &AtomicBool,
    deadline: Instant,
) -> io::Result<(End, bool)> {
    let mut acknowledgements = child.stdin.take().ok_or(io::ErrorKind::InvalidData)?;
    let mut input = BufReader::new(child.stdout.take().ok_or(io::ErrorKind::InvalidData)?);
    let mut frame = Vec::new();
    let mut partial = false;
    let mut output = io::stdout().lock();
    let base = options.save.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
    for pass in 1..=MAX_PASSES + 1 {
        frame.clear();
        (&mut input)
            .take((capture::MAX_REPLY + 1) as u64)
            .read_until(b'\n', &mut frame)?;
        if frame.len() > capture::MAX_REPLY || frame.last() != Some(&b'\n') {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if frame.first() == Some(&b'"') {
            let end: End = serde_json::from_slice(&frame)?;
            return Ok((end, partial));
        }
        let (update, saved, routing): InventoryFrame = serde_json::from_slice(&frame)?;
        let (_, expected_id) = base.watch_run(pass).ok_or(io::ErrorKind::InvalidData)?;
        if pass > MAX_PASSES
            || update.pass != pass
            || !update.coverage.valid()
            || update.coverage.profile_registry_version != options.registry.version()
            || saved
                .as_ref()
                .is_some_and(|id| id != &expected_id || update.changed_during_scan)
            || saved.is_none() && routing.is_some()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let observation = if let Some(id) = &saved {
            let request = options.request(id).ok_or(io::ErrorKind::InvalidData)?;
            let reply = capture::observe_prepared(
                &request,
                &update.coverage,
                routing,
                cancel,
                Some(deadline),
            )
            .ok_or(io::ErrorKind::InvalidData)?;
            partial |= reply.partial;
            Some(reply.output)
        } else {
            None
        };
        emit_line(
            &mut output,
            &json!({
                "schema_version":1,"update":update,"saved_run":saved,"observation":observation
            }),
        )?;
        acknowledgements.write_all(&[1])?;
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn successful(end: &End) -> bool {
    *end == End::Elapsed
}

pub fn run(args: impl Iterator<Item = OsString>, private: bool) -> Result<ExitCode, &'static str> {
    let args = args.collect::<Vec<_>>();
    let options = Options::parse(args.iter().cloned())?;
    let guard = OfflineGuard::enter().map_err(|_| "offline_guard_unavailable")?;
    let cancel = ds_isolation::cancellation_flag().map_err(|_| "cancellation_unavailable")?;
    let complete = if options.observe && !private {
        let deadline = Instant::now() + Duration::from_secs(u64::from(options.seconds));
        let mut child = Command::new("/proc/self/exe")
            .env_clear()
            .arg(WORKER)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "watch_refused")?;
        let (end, partial) = match consume_inventory(&mut child, &options, cancel, deadline) {
            Ok(result) => result,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("watch_refused");
            }
        };
        if child.wait().ok().and_then(|status| status.code())
            != Some(if successful(&end) { 0 } else { 2 })
        {
            return Err("watch_refused");
        }
        emit_line(
            &mut io::stdout().lock(),
            &json!({"schema_version":1,"end":end,"observation_partial":partial}),
        )
        .map_err(|_| "serialization_failed")?;
        successful(&end) && !partial
    } else {
        if private && !options.observe {
            return Err("invalid_watch");
        }
        successful(&inventory(&guard, &options, private, cancel)?)
    };
    Ok(if complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}
