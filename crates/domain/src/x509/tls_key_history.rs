//! Portable file-history evidence bound to a selected TLS certificate comparison.
use super::{apache_tls, nginx_tls, DeclaredTlsKeyFile, TlsFileTarget, TlsKeyRole};
use crate::{
    file_objects::history::{Capture, Unavailable},
    graph::timestamp,
    scan_lineage::MAX_REFERENCES,
    wire::{self, Object},
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = if apache_tls::comparison::MAX_BYTES > nginx_tls::comparison::MAX_BYTES
{
    apache_tls::comparison::MAX_BYTES + 2048
} else {
    nginx_tls::comparison::MAX_BYTES + 2048
};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsConfigurationKind {
    Apache,
    Nginx,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    #[serde(deserialize_with = "wire::record")]
    pub capture: Capture,
    pub declaration: u16,
    pub ordinal: u32,
}

impl Selection {
    fn valid(&self) -> bool {
        self.capture.valid()
            && self.ordinal < self.capture.candidates
            && (1..=MAX_REFERENCES).contains(&usize::from(self.declaration))
    }

    fn matches<S>(
        &self,
        capture: &Capture,
        declarations: &[DeclaredTlsKeyFile<S>],
        role: TlsKeyRole,
    ) -> bool {
        self.capture == *capture
            && declarations.iter().any(|file| {
                file.declaration == self.declaration
                    && file.role == role
                    && matches!(file.target, TlsFileTarget::Selected { ordinal, .. } if ordinal == self.ordinal)
            })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectEvidence {
    MatchingTag {
        metadata_changed: bool,
        modified_time_changed: Option<bool>,
    },
    DifferentTagAtSamePath,
    NoSelectedMatch,
    Ambiguous,
    Unavailable {
        reason: Unavailable,
    },
    DifferentScanScope,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsKeyFileHistory {
    pub configuration: TlsConfigurationKind,
    pub role: TlsKeyRole,
    #[serde(deserialize_with = "wire::record")]
    pub earlier: Selection,
    #[serde(deserialize_with = "wire::record")]
    pub later: Selection,
    pub same_recorded_location: Option<bool>,
    #[serde(deserialize_with = "wire::record")]
    pub object: ObjectEvidence,
}

impl TlsKeyFileHistory {
    fn valid(&self) -> bool {
        self.earlier.valid()
            && self.later.valid()
            && self.earlier.capture.sequence < self.later.capture.sequence
            && timestamp(&self.earlier.capture.completed_at)
                .ok()
                .zip(timestamp(&self.later.capture.completed_at).ok())
                .is_some_and(|(earlier, later)| earlier < later)
            && match self.object {
                ObjectEvidence::DifferentScanScope => self.same_recorded_location.is_none(),
                ObjectEvidence::DifferentTagAtSamePath => self.same_recorded_location == Some(true),
                ObjectEvidence::Unavailable {
                    reason: Unavailable::TargetNotLater,
                } => false,
                _ => self.same_recorded_location.is_some(),
            }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Comparison {
    Apache {
        #[serde(deserialize_with = "wire::record")]
        certificate_comparison: Box<apache_tls::comparison::Comparison>,
    },
    Nginx {
        #[serde(deserialize_with = "wire::record")]
        certificate_comparison: Box<nginx_tls::comparison::Comparison>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    history: TlsKeyFileHistory,
    #[serde(deserialize_with = "wire::record")]
    comparison: Comparison,
}

impl Snapshot {
    pub fn new(history: TlsKeyFileHistory, comparison: Comparison) -> Option<Self> {
        let snapshot = Self {
            schema_version: 1,
            history,
            comparison,
        };
        snapshot.valid().then_some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.valid() {
            return None;
        }
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        snapshot.valid().then_some(snapshot)
    }

    pub fn history(&self) -> &TlsKeyFileHistory {
        &self.history
    }

    pub fn comparison(&self) -> &Comparison {
        &self.comparison
    }

    fn valid(&self) -> bool {
        if self.schema_version != 1 || !self.history.valid() {
            return false;
        }
        let role = self.history.role;
        match (&self.comparison, self.history.configuration) {
            (
                Comparison::Apache {
                    certificate_comparison,
                },
                TlsConfigurationKind::Apache,
            ) => certificate_comparison.report().is_some_and(|report| {
                self.history.earlier.matches(
                    report.earlier.capture,
                    &report.earlier.declared_key_files,
                    role,
                ) && self.history.later.matches(
                    report.later.capture,
                    &report.later.declared_key_files,
                    role,
                )
            }),
            (
                Comparison::Nginx {
                    certificate_comparison,
                },
                TlsConfigurationKind::Nginx,
            ) => {
                certificate_comparison.validate().is_some()
                    && certificate_comparison.report().is_some_and(|report| {
                        self.history.earlier.matches(
                            report.earlier.capture,
                            &report.earlier.declared_key_files,
                            role,
                        ) && self.history.later.matches(
                            report.later.capture,
                            &report.later.declared_key_files,
                            role,
                        )
                    })
            }
            _ => false,
        }
    }
}
