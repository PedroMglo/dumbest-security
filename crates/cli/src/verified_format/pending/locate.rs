//! Display current paths for saved occurrences in a local terminal.
use super::{
    catalog_location, metadata, normalized_roots, selected_path, Limits, OfflineGuard, Registry,
    Reply, ScanOptions, ScanScope, SqliteGraphCatalog, DOMAIN, MAX_PROFILES,
    MAX_VERIFIED_FORMAT_BATCH,
};
use crate::verified_format::add_evidence_label;
use ds_domain::{
    formats::{
        occurrence_review::{Filter, Observation, ReadGap},
        FormatEvidence,
    },
    snapshot::Profile,
    RunId,
};
use ds_storage::graph::identities::OccurrenceLocation;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::IsTerminal,
    path::{Path, PathBuf},
};

pub const COMMAND: &str = "locate-occurrences";

pub fn run(mut args: impl Iterator<Item = OsString>) -> Option<Reply> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    let guard = OfflineGuard::enter().ok()?;
    let (dir, keys, domain) = catalog_location(&mut args)?;
    let scan = RunId::parse(args.next()?.to_str()?)?;
    let mut scope = ScanScope::Tree;
    let mut entries = None;
    let mut ordinals = Vec::new();
    let mut filter = Filter::All;
    let mut profile = None;
    let mut through = None;
    let mut after = None;
    let mut include_location_only = false;
    let partition_stdin = loop {
        let arg = args.next()?;
        let value = arg.to_str()?;
        match value {
            "--" => break false,
            "--partition-stdin" if scope == ScanScope::Tree => break true,
            "--include-location-only" if !include_location_only => include_location_only = true,
            "--no-recursive" if scope == ScanScope::Tree => scope = ScanScope::Shallow,
            "--files" if scope == ScanScope::Tree => scope = ScanScope::Files,
            "--max-entries" if entries.is_none() => {
                entries = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--evidence" => {
                filter = add_evidence_label(
                    filter,
                    FormatEvidence::from_label(args.next()?.to_str()?)?,
                )?;
            }
            "--read-gap" if filter == Filter::All => {
                filter = Filter::ReadGap {
                    gap: ReadGap::parse(args.next()?.to_str()?)?,
                };
            }
            "--profile" if profile.is_none() => {
                profile = Some(Profile::parse(args.next()?.to_str()?)?)
            }
            "--through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--after" if after.is_none() => after = Some(args.next()?.to_str()?.parse().ok()?),
            _ if ordinals.len() < MAX_VERIFIED_FORMAT_BATCH => {
                let ordinal = value.strip_prefix("occ.")?.parse::<u32>().ok()?;
                if ordinal as usize >= MAX_PROFILES || value != format!("occ.{ordinal:05}") {
                    return None;
                }
                ordinals.push(ordinal);
            }
            _ => return None,
        }
    };
    let filtered = filter != Filter::All;
    if filtered {
        if domain != DOMAIN || !ordinals.is_empty() || (after.is_some() && through.is_none()) {
            return None;
        }
        if let Some(profile) = profile {
            filter = filter.with_profile(profile);
        }
    } else if ordinals.is_empty() || profile.is_some() || through.is_some() || after.is_some() {
        return None;
    } else {
        ordinals.sort_unstable();
        if ordinals.windows(2).any(|pair| pair[0] == pair[1]) {
            return None;
        }
    }
    let targets = if partition_stdin {
        if args.next().is_some() {
            return None;
        }
        let input = guard.read_local_selection(ds_discovery::partitions::MAX_PLAN_ENTRY_BYTES)?;
        let partition = ds_discovery::partitions::decode_selection(&input)?;
        scope = if partition.recursive {
            ScanScope::Tree
        } else {
            ScanScope::Files
        };
        partition.targets
    } else {
        args.take(1025).map(PathBuf::from).collect()
    };
    let defaults = Limits::default();
    let limits = Limits {
        entries: entries.unwrap_or(defaults.entries),
        candidates: MAX_PROFILES,
        depth: if scope == ScanScope::Files { 0 } else { 64 },
        ..defaults
    };
    if !limits.valid() {
        return None;
    }
    let roots = normalized_roots(&dir, &keys, targets)?;
    let search = Search {
        roots: &roots,
        scope,
        limits,
        include_location_only,
    };
    let boot_id = search.confine(&guard, &dir, &keys)?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, &domain, false).ok()?;
    let lookup = if filtered {
        Lookup::Filtered {
            filter,
            through,
            after,
        }
    } else {
        Lookup::Occurrences(ordinals)
    };
    search.reply(&guard, boot_id, catalog, &scan, lookup)
}

pub(super) enum Lookup {
    Occurrences(Vec<u32>),
    Filtered {
        filter: Filter,
        through: Option<i64>,
        after: Option<u32>,
    },
}

pub(super) struct Search<'a> {
    pub roots: &'a [PathBuf],
    pub scope: ScanScope,
    pub limits: Limits,
    pub include_location_only: bool,
}

impl Search<'_> {
    pub fn confine(&self, guard: &OfflineGuard, dir: &Path, keys: &Path) -> Option<[u8; 36]> {
        let boot_id = guard.file_object_boot_id()?;
        guard
            .restrict_scan_and_catalog_read(
                self.roots
                    .iter()
                    .filter(|_| self.scope != ScanScope::Files)
                    .cloned(),
                dir,
                keys,
            )
            .ok()?;
        Some(boot_id)
    }

    pub fn reply(
        &self,
        guard: &OfflineGuard,
        boot_id: [u8; 36],
        catalog: SqliteGraphCatalog,
        scan: &RunId,
        lookup: Lookup,
    ) -> Option<Reply> {
        let (plan, page, ordinals) = match lookup {
            Lookup::Occurrences(ordinals) => {
                let plan = catalog
                    .plan_recorded_versions(scan, self.roots, self.scope, &ordinals)
                    .ok()?;
                (plan, None, ordinals)
            }
            Lookup::Filtered {
                filter,
                through,
                after,
            } => {
                let (plan, page) = catalog
                    .plan_recorded_filtered_versions(
                        scan, self.roots, self.scope, through, after, filter,
                    )
                    .ok()?;
                let ordinals = page.items.iter().map(|row| row.position.ordinal).collect();
                (plan, Some(page), ordinals)
            }
        };
        drop(catalog);
        let traverse = if self.include_location_only {
            plan.has_locations()
        } else {
            !plan.is_empty()
        };
        let (metadata_complete, mut locations) = if traverse {
            let options = ScanOptions {
                recursive: self.scope.recursive(),
                limits: self.limits,
                registry: Registry::from_version(plan.registry_version())?,
            };
            let (report, capture) = metadata(
                guard,
                self.roots,
                options,
                boot_id,
                ds_isolation::cancellation_flag().ok()?,
            )?;
            (
                Some(report.complete_within_requested_scope),
                plan.locate(&report, &capture, self.include_location_only)
                    .ok()?,
            )
        } else {
            (None, BTreeMap::new())
        };
        let mut partial = (!ordinals.is_empty() && metadata_complete != Some(true))
            || page.as_ref().is_some_and(|page| !page.capture.complete);
        let mut items = Vec::with_capacity(ordinals.len());
        for (index, ordinal) in ordinals.into_iter().enumerate() {
            let occurrence = format!("occ.{ordinal:05}");
            let mut item = match locations
                .remove(&ordinal)
                .unwrap_or(OccurrenceLocation::Untracked)
            {
                OccurrenceLocation::VersionMatched(hex) => {
                    terminal_path(self.roots, self.scope, occurrence, hex, true)?
                }
                OccurrenceLocation::LocationOnly(hex) => {
                    partial = true;
                    terminal_path(self.roots, self.scope, occurrence, hex, false)?
                }
                OccurrenceLocation::Unresolved => {
                    partial = true;
                    json!({"occurrence": occurrence, "status": "unresolved"})
                }
                OccurrenceLocation::Untracked => {
                    partial = true;
                    json!({"occurrence": occurrence, "status": "untracked"})
                }
            };
            if let Some(page) = &page {
                let observation = &page.items.get(index)?.observation;
                if page.window.filter.read_gap().is_some() {
                    item["gap"] = json!(observation.read_gap()?);
                }
                if let Observation::Observed { sequence, sample } = observation {
                    item["observation_sequence"] = json!(sequence);
                    item["prefix_only"] = json!(sample.prefix_only);
                }
            }
            items.push(item);
        }
        let mut output = json!({"metadata_complete": metadata_complete, "items": items});
        if let Some(page) = page {
            let mut summary = json!({
                "capture": page.capture,
                "window": page.window,
                "coverage": page.coverage,
                "profile_coverage": page.profile_coverage(),
            });
            if page.window.filter.read_gap().is_some() {
                summary["matching_occurrences"] = json!(page.matching_read_gaps()?);
                output["read_gaps"] = summary;
            } else {
                summary["matches"] = json!(page.evidence_matches()?);
                output["evidence"] = summary;
            }
        }
        locations.is_empty().then_some(Reply { output, partial })
    }
}

fn terminal_path(
    roots: &[PathBuf],
    scope: ScanScope,
    occurrence: String,
    hex: String,
    version_matched: bool,
) -> Option<Value> {
    let path = selected_path(&hex, roots, scope)?;
    let (status, text_key, hex_key) = if version_matched {
        ("matched", "path", "path_hex")
    } else {
        ("location_only", "location_path", "location_path_hex")
    };
    let mut item = json!({"occurrence": occurrence, "status": status});
    match path.to_str().filter(|path| terminal_safe(path)) {
        Some(path) => item[text_key] = json!(path),
        None => item[hex_key] = json!(hex),
    }
    Some(item)
}

fn terminal_safe(path: &str) -> bool {
    !path.chars().any(|ch| {
        ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}
