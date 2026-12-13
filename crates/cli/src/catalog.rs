//! Local snapshot commands. Never accept graph JSON or values on the command line.
use ds_domain::{graph::ValidatedGraph, RunId, ScanReport};
use ds_isolation::OfflineGuard;
use ds_lineage::{
    catalog::{search, Filter},
    Direction,
};
use ds_storage::graph::{GraphStoragePort, SqliteGraphCatalog};
use serde_json::{json, Value};
use std::{ffi::OsString, path::PathBuf};

pub fn now() -> String {
    chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now()).to_rfc3339()
}

pub struct Selection {
    dir: PathBuf,
    domain: String,
    run: RunId,
}

impl Selection {
    pub fn parse(args: &mut impl Iterator<Item = OsString>) -> Option<Self> {
        let dir = PathBuf::from(args.next()?);
        let domain = args.next()?.into_string().ok()?;
        let run = RunId::parse(args.next()?.to_str()?)?;
        if !dir.is_absolute() || domain.len() > 128 {
            return None;
        }
        Some(Self { dir, domain, run })
    }
    pub fn save(
        &self,
        guard: &OfflineGuard,
        report: &ScanReport,
        start: &str,
    ) -> Result<(), &'static str> {
        let g = ds_discovery::projection::snapshot(report, &self.domain, start, &now())
            .map_err(|_| "invalid_snapshot")?;
        let mut db = SqliteGraphCatalog::local(guard, &self.dir, &self.domain, true)
            .map_err(|_| "catalog_unavailable")?;
        db.ingest_graph(&self.run, &g).map_err(|e| match e {
            ds_storage::StorageError::Conflict => "snapshot_conflict",
            _ => "snapshot_write_failed",
        })
    }
    fn load(&self, guard: &OfflineGuard) -> Option<ValidatedGraph> {
        let db = SqliteGraphCatalog::local(guard, &self.dir, &self.domain, false).ok()?;
        db.load_graph(&self.run).ok()?
    }
}

pub fn query(
    guard: &OfflineGuard,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> Option<Value> {
    use ds_domain::graph::{decode, ValidationMode};
    let (cmd, g) = if cmd == "demo" {
        let fixture = include_bytes!("../../../fixtures/graph-v1.json");
        (
            args.next()?.into_string().ok()?,
            decode(fixture, "domain.synthetic", ValidationMode::Synthetic).ok()?,
        )
    } else {
        (cmd.to_owned(), Selection::parse(&mut args)?.load(guard)?)
    };
    let arg = args.next().map(|x| x.into_string()).transpose().ok()?;
    let as_of = match args.next() {
        None => None,
        Some(flag) if cmd == "lineage" && flag == "--as-of" => {
            Some(args.next()?.into_string().ok()?)
        }
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let arg = arg.as_deref();
    let result = match cmd.as_str() {
        "catalog" => {
            let page = search(
                &g,
                Filter {
                    kind: None,
                    asset_type: None,
                    id_prefix: None,
                    after_id: arg,
                    limit: 100,
                },
            )
            .ok()?;
            let ids: std::collections::BTreeSet<_> =
                page.items.iter().map(|i| i.id.as_str()).collect();
            let evidence: Vec<_> = g
                .graph()
                .observations
                .iter()
                .filter(|o| ids.contains(o.subject_id.as_str()))
                .collect();
            json!({"page":page,"observations":evidence,"runs":g.graph().scan_runs})
        }
        "lineage" => {
            json!(ds_lineage::neighborhood(
                &g,
                arg?,
                Direction::Both,
                as_of.as_deref(),
                Default::default()
            )
            .ok()?)
        }
        "impact" => json!(ds_lineage::impact(&g, arg?, Default::default()).ok()?),
        "review" => json!(ds_governance::evaluate(&g, arg?, Default::default()).ok()?),
        _ => return None,
    };
    Some(
        json!({"schema_version":1,"synthetic":g.mode()==ValidationMode::Synthetic,"result":result}),
    )
}
