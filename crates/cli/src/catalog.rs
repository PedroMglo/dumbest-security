//! Local snapshot commands. Never accept graph JSON or values on the command line.
use ds_domain::{graph::ValidatedGraph, RunId, ScanReport};
use ds_isolation::OfflineGuard;
use ds_sdk::{Change, Direction, Filter, Session};
use ds_storage::graph::{GraphStoragePort, SqliteGraphCatalog};
use serde_json::{json, Value};
use std::{ffi::OsString, path::PathBuf};

use ds_domain::snapshot::{Snapshot, SnapshotReader, DOMAIN, MAX_BYTES};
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

    pub fn directories(&self) -> (&std::path::Path, &std::path::Path) {
        (&self.dir, &self.keys)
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
    pub fn save(
        &self,
        guard: &OfflineGuard,
        report: &ScanReport,
        start: &str,
        targets: &[PathBuf],
        recursive: bool,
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
        db.record_scan(&self.run, &g, report, &roots, recursive)
            .map_err(|e| match e {
                ds_storage::StorageError::Conflict => "snapshot_conflict",
                _ => "snapshot_write_failed",
            })
    }
    fn load(&self, guard: &OfflineGuard) -> Option<ValidatedGraph> {
        let db =
            SqliteGraphCatalog::local(guard, &self.dir, &self.keys, &self.domain, false).ok()?;
        db.load_graph(&self.run).ok()?
    }
}

pub fn query(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_domain::graph::{decode, ValidationMode};
    if matches!(cmd, "assign" | "members" | "identity-events") {
        return identities(guard, cmd, args);
    }
    if matches!(cmd, "reviews" | "annotate" | "events") {
        return reviews(guard, cmd, args);
    }
    if matches!(
        cmd,
        "reconcile" | "trace" | "verify" | "copy" | "history" | "diff" | "coverage"
    ) {
        let dir = PathBuf::from(args.next()?);
        let keys = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        let mut db = SqliteGraphCatalog::local(guard, &dir, &keys, &domain, false).ok()?;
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
        if cmd == "copy" {
            let dest = PathBuf::from(args.next()?);
            let dest_keys = PathBuf::from(args.next()?);
            if args.next().is_some() {
                return None;
            }
            db.copy_to(guard, &dest, &dest_keys).ok()?;
        } else {
            if args.next().is_some() {
                return None;
            }
            db.verify().ok()?;
        }
        return Some(json!({"schema_version":1,"verified":true}));
    }
    if cmd == "snapshot" {
        let s = Selection::parse(&mut args)?;
        if args.next().is_some() || s.domain != DOMAIN {
            return None;
        }
        let mut db = SqliteGraphCatalog::local(guard, &s.dir, &s.keys, DOMAIN, false).ok()?;
        return Some(json!(db.read_snapshot(&s.run).ok()??));
    }
    let (cmd, g, domain, mode) = if cmd == "from-snapshot" {
        (
            args.next()?.into_string().ok()?,
            read_snapshot_pipe(guard)?,
            DOMAIN.to_owned(),
            ValidationMode::Catalog,
        )
    } else if matches!(cmd, "synthetic-pki" | "synthetic-pki-context") {
        let at = args.next()?;
        let at = at.to_str().filter(|s| s.len() <= 64)?;
        let at = chrono::DateTime::parse_from_rfc3339(at).ok()?.timestamp();
        let query = args.next()?.into_string().ok()?;
        let pipe = guard.restrict_to_snapshot_pipe().ok()?;
        let graph = if cmd == "synthetic-pki-context" {
            ds_pki::inspect_synthetic_context_pipe(pipe, at)?
        } else {
            ds_pki::inspect_synthetic_pipe(pipe, at)?
        };
        (query, graph, DOMAIN.to_owned(), ValidationMode::Synthetic)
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
    let view = Session::bind(guard, &g, &domain, mode)?;
    let arg = args.next().map(|x| x.into_string()).transpose().ok()?;
    let arg = arg.as_deref();
    let result = match cmd.as_str() {
        "overview" if arg.is_none() => json!(view.overview()),
        "catalog" | "find" => {
            let after = args.next().map(|x| x.into_string()).transpose().ok()?;
            let (id_prefix, after_id) = if cmd == "find" {
                (Some(arg?), after.as_deref())
            } else {
                if after.is_some() {
                    return None;
                }
                (None, arg)
            };
            json!(view.catalog(Filter {
                kind: None,
                asset_type: None,
                id_prefix,
                after_id,
                limit: 100
            })?)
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
                Some(flag) if flag == "--as-of" => Some(args.next()?.into_string().ok()?),
                _ => return None,
            };
            json!(view.lineage(arg?, Direction::Both, at.as_deref(), Default::default())?)
        }
        "identity" => json!(view.identity(arg?)?),
        "impact" => match args.next() {
            None => json!(view.impact(arg?, Default::default())?),
            Some(flag) if flag == "--as-of" => {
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
    args.next().is_none().then_some(result)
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
        let mut db = SqliteGraphCatalog::edit_existing(guard, &dir, &keys, &domain).ok()?;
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
    let mut db = SqliteGraphCatalog::local(guard, &dir, &keys, &domain, false).ok()?;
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
    if cmd == "assign" {
        use ds_storage::graph::identities::Declaration;
        let s = Selection::parse(&mut args)?;
        let occurrence = args.next()?.into_string().ok()?;
        let event = args.next()?.to_str()?.parse().ok()?;
        let prior: u32 = args.next()?.to_str()?.parse().ok()?;
        let asset = args.next()?.to_str()?.parse().ok()?;
        let version = args.next()?.to_str()?.parse().ok()?;
        let effective = args.next()?.into_string().ok()?;
        if args.next().is_some() {
            return None;
        }
        let mut db = SqliteGraphCatalog::edit_existing(guard, &s.dir, &s.keys, &s.domain).ok()?;
        let seq = db
            .declare_identity(
                &s.run,
                &occurrence,
                Declaration {
                    event,
                    prior: (prior != 0).then_some(prior),
                    asset,
                    version,
                    effective: &effective,
                },
            )
            .ok()?;
        return Some(json!({"schema_version":1,"sequence":seq}));
    }
    let dir = PathBuf::from(args.next()?);
    let keys = PathBuf::from(args.next()?);
    let domain = args.next()?.into_string().ok()?;
    let membership = if cmd == "members" {
        Some((
            args.next()?.to_str()?.parse().ok()?,
            args.next()?.into_string().ok()?,
        ))
    } else {
        None
    };
    let (mut through, mut after) = (None, None);
    while let Some(flag) = args.next() {
        let n = args.next()?.to_str()?.parse().ok()?;
        match flag.to_str()? {
            "--through" if through.is_none() => through = Some(n),
            "--after" if after.is_none() => after = Some(n),
            _ => return None,
        }
    }
    let db = SqliteGraphCatalog::local(guard, &dir, &keys, &domain, false).ok()?;
    let page = db
        .identity_page(
            membership.as_ref().map(|(id, t)| (*id, t.as_str())),
            through,
            after.unwrap_or(0),
        )
        .ok()?;
    Some(json!({"schema_version":1,"page":page}))
}
