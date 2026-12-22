//! Read catalog coverage without reopening any scanned path.
use super::{catalog_location, OfflineGuard, SqliteGraphCatalog};
use ds_domain::{
    formats::occurrence_review::{capture_coverage, capture_impact::set::MAX_CAPTURES},
    snapshot::Profile,
    RunId,
};
use serde_json::json;
use std::ffi::OsString;

pub const COMMAND: &str = "capture-format-coverage";
pub(super) const MAX_REPLY: usize = capture_coverage::MAX_BYTES;

pub fn run(mut args: impl Iterator<Item = OsString>) -> Option<String> {
    let (dir, keys, domain) = catalog_location(&mut args)?;
    let mut scans = vec![RunId::parse(args.next()?.to_str()?)?];
    let mut through = None;
    let mut profile = None;
    let mut snapshot = false;
    while let Some(flag) = args.next() {
        match flag.to_str()? {
            "--scan" if scans.len() < MAX_CAPTURES => {
                scans.push(RunId::parse(args.next()?.to_str()?)?);
            }
            "--through" if through.is_none() => {
                through = Some(args.next()?.to_str()?.parse().ok()?)
            }
            "--profile" if profile.is_none() => {
                profile = Some(Profile::parse(args.next()?.to_str()?)?);
            }
            "--snapshot" if !snapshot => snapshot = true,
            _ => return None,
        }
    }
    let guard = OfflineGuard::enter().ok()?;
    if snapshot {
        guard.require_snapshot_output().ok()?;
    }
    guard.restrict_catalog(&dir, &keys, false).ok()?;
    let catalog = SqliteGraphCatalog::local(&guard, &dir, &keys, &domain, false).ok()?;
    let coverage = catalog
        .capture_format_coverage_with_profile(&scans, through, profile)
        .ok()?;
    if snapshot {
        return coverage.encode();
    }
    let captures = scans
        .iter()
        .zip(coverage.captures())
        .enumerate()
        .map(|(index, (scan, row))| {
            let mut receipt = json!({
                "scan":scan.as_str(),
                "metadata_complete":row.capture.complete,
                "candidates":row.capture.candidates,
                "coverage":row.coverage,
                "prefix_observed":row.prefix_observed,
            });
            if let Some(reads) = coverage.profile_reads(index) {
                let mut profile = profile_receipt(reads);
                if coverage.is_local_metadata() {
                    profile.as_object_mut()?.remove("content_complete");
                }
                receipt["profile_coverage"] = profile;
            }
            Some(receipt)
        })
        .collect::<Option<Vec<_>>>()?;
    let mut output = json!({"through":coverage.through(),"captures":captures});
    if coverage.is_local_metadata() {
        output["local_metadata"] = json!(true);
    }
    if let Some(profile) = coverage.profile() {
        output["profile"] = json!(profile.label());
    }
    let output = output.to_string();
    (output.len() < MAX_REPLY).then_some(output)
}

pub(super) fn profile_receipt(reads: capture_coverage::ReadCoverage) -> serde_json::Value {
    json!({
        "candidates":reads.candidates(),
        "coverage":reads.coverage,
        "prefix_observed":reads.prefix_observed,
        "content_complete":reads.content_complete(),
    })
}
