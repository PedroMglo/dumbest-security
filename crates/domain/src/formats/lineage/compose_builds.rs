use serde::{Deserialize, Serialize};

/// One service's build recipe selection, in manifest service order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ComposeBuild {
    Absent {},
    Deferred {},
    Unselected {},
    Selected { occurrence: u16 },
}

pub(super) fn targets(builds: &[ComposeBuild]) -> impl Iterator<Item = (u16, u16)> + '_ {
    builds.iter().enumerate().filter_map(|(index, build)| {
        let ComposeBuild::Selected { occurrence } = *build else {
            return None;
        };
        Some(((index + 1) as u16, occurrence))
    })
}
