//! Match profile names only within the captured file selection.
use super::{ini, profiles};
use crate::formats::{
    detect,
    selected_file_lineage::{format_snapshot, project_recorded, project_selected},
};
use ds_domain::formats::lineage::{
    aws_profiles::{AwsProfiles, ProfileSection, SourceProfile, MAX_AWS_PROFILES},
    FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{collections::BTreeMap, path::Path};

pub fn project_aws_profile_lineage(guard: LocalFilesGuard<'_>, at: &str) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at))
}

pub fn project_recorded_aws_profile_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at))
}

fn project(files: &[(&Path, &[u8])], at: &str) -> Option<FormatLineage> {
    let mut names = BTreeMap::<&str, Option<u16>>::new();
    let mut entries = Vec::new();
    for (file, &(_, bytes)) in files.iter().enumerate() {
        let text = std::str::from_utf8(bytes)
            .ok()?
            .trim_start_matches('\u{feff}');
        for profile in profiles(text)? {
            if entries.len() == MAX_AWS_PROFILES {
                return None;
            }
            names
                .entry(profile.name)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(entries.len() as u16));
            let selector = if profile.config {
                profile
                    .options
                    .iter()
                    .find(|setting| setting.key.eq_ignore_ascii_case("source_profile"))
                    .map(|setting| setting.scalar().ok_or(()))
                    .transpose()
                    .ok()?
            } else {
                None
            };
            entries.push((file as u16, selector));
        }
    }
    let sections = entries
        .into_iter()
        .map(|(file, selector)| ProfileSection {
            file,
            source: selector.map(|name| resolve(name, &names)),
        })
        .collect();
    let first = detect(files.first()?.1);
    FormatLineage::from_aws_profiles(format_snapshot(files, first, at)?, AwsProfiles { sections })
}

fn resolve(name: &str, names: &BTreeMap<&str, Option<u16>>) -> SourceProfile {
    if name.is_empty() {
        return SourceProfile::Empty {};
    }
    if !ini::identifier(name) {
        return SourceProfile::Deferred {};
    }
    match names.get(name) {
        Some(Some(profile)) => SourceProfile::Selected { profile: *profile },
        Some(None) => SourceProfile::Ambiguous {},
        None => SourceProfile::Unselected {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_unique_selected_names_and_reports_cycles() {
        let files: &[(&Path, &[u8])] = &[
            (
                Path::new("/synthetic/first"),
                include_bytes!("../../../../../fixtures/aws-shared-profile-v1"),
            ),
            (
                Path::new("/synthetic/second"),
                include_bytes!("../../../../../fixtures/aws-source-profiles-v1"),
            ),
            (
                Path::new("/synthetic/third"),
                include_bytes!("../../../../../fixtures/aws-profile-region-v1"),
            ),
        ];
        let lineage = project(files, "2026-03-01T00:00:00Z").unwrap();
        let profiles = lineage.aws_profiles().unwrap();
        assert_eq!(profiles.sections.len(), 13);
        assert_eq!(
            profiles.sections[3].source,
            Some(SourceProfile::Selected { profile: 1 })
        );
        assert_eq!(
            profiles.sections[4].source,
            Some(SourceProfile::Unselected {})
        );
        assert_eq!(
            profiles.sections[5].source,
            Some(SourceProfile::Ambiguous {})
        );
        assert_eq!(profiles.sections[9].source, Some(SourceProfile::Empty {}));
        assert_eq!(
            profiles.sections[10].source,
            Some(SourceProfile::Deferred {})
        );
        assert_eq!(profiles.cycle_members(), [6, 7, 8]);
        assert_eq!(profiles.matched_references(), 5);
        let graph = lineage.graph().unwrap();
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| { edge.from_id == "aws.profile.003" && edge.to_id == "aws.profile.001" }));
        assert!(graph
            .graph()
            .relationships
            .iter()
            .all(|edge| edge.from_id != edge.to_id));
        let bytes = lineage.encode().unwrap();
        let json = std::str::from_utf8(&bytes).unwrap();
        assert!(!json.contains("CANARY") && !json.contains("/synthetic"));
        assert_eq!(FormatLineage::decode_stored(&bytes).unwrap(), lineage);
    }
}
