use crate::profiles::Registry;
use ds_domain::coverage::symlink_profiles::ProfileVisits;
use std::{collections::BTreeMap, path::Path};

/// Keep only registry labels after the caller identifies a pinned link.
#[derive(Default)]
pub(super) struct SymlinkVisits(BTreeMap<&'static str, ProfileVisits>);

impl SymlinkVisits {
    pub(super) fn record(&mut self, registry: Registry, path: &Path) {
        if let Some(profile) = registry.classify_path(path) {
            self.add(ProfileVisits {
                profile: profile.id,
                visits: 1,
            });
        }
    }

    fn add(&mut self, row: ProfileVisits) {
        self.0
            .entry(row.profile.label())
            .and_modify(|total| total.visits += row.visits)
            .or_insert(row);
    }

    pub(super) fn extend(&mut self, rows: impl IntoIterator<Item = ProfileVisits>) {
        for row in rows {
            self.add(row);
        }
    }

    pub(super) fn into_profiles(self) -> Vec<ProfileVisits> {
        self.0.into_values().collect()
    }
}
