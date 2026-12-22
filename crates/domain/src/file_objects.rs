//! Ephemeral metadata used by the local catalog to suggest possible moves.
//! Raw file objects have no serialization or debug representation.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod history;
pub mod move_review;

#[derive(PartialEq, Eq, Hash)]
pub struct FileObject {
    pub mount: u64,
    pub device: u64,
    pub inode: u64,
    pub born_seconds: i64,
    pub born_nanos: u32,
    pub modified: Option<(i64, u32)>,
    pub changed: Option<(i64, u32)>,
}

pub struct FileObjectCapture {
    pub boot_id: [u8; 36],
    /// Ordered alongside the candidates in the scan report.
    pub objects: Vec<Option<FileObject>>,
    /// Optional version diagnostics in the same occurrence order.
    pub version_diagnostics: Option<VersionDiagnostics>,
}

#[derive(Default)]
pub struct VersionDiagnostics {
    pub reasons: Vec<Option<UntrackedReason>>,
    /// Groups contain only occurrence ordinals from this capture.
    pub hard_link_groups: Vec<Vec<u32>>,
}

impl FileObjectCapture {
    pub fn with_version_diagnostics(boot_id: [u8; 36]) -> Self {
        Self {
            boot_id,
            objects: Vec::new(),
            version_diagnostics: Some(VersionDiagnostics::default()),
        }
    }
}

/// Why a retained metadata occurrence has no version binding.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UntrackedReason {
    MultipleHardLinks,
    AttributesUnavailable,
    VerificationInterrupted,
}

/// Counts describe retained candidates only. No file attributes enter the summary.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VersionTracking {
    pub tracked: u64,
    #[serde(deserialize_with = "crate::wire::unique_map")]
    pub untracked: BTreeMap<UntrackedReason, u64>,
}

impl VersionTracking {
    pub(crate) fn valid(&self, candidates: u64) -> bool {
        self.untracked
            .values()
            .try_fold(self.tracked, |total, &count| {
                if count == 0 {
                    return None;
                }
                total.checked_add(count)
            })
            == Some(candidates)
    }

    pub fn record(&mut self, reason: Option<UntrackedReason>) {
        if let Some(reason) = reason {
            *self.untracked.entry(reason).or_default() += 1;
        } else {
            self.tracked += 1;
        }
    }
}
