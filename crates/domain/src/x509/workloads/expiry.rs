//! Evaluate recorded certificate windows with the archived workload associations.
pub mod bundle;

use super::{Outcome, Review};
use crate::{
    file_objects::history::Capture,
    graph,
    scan_lineage::reference_page::ReferenceSummary,
    x509::{instant, BundlePage, Certificate, Window},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU16,
};

pub const DEFAULT_WARNING_DAYS: u16 = 30;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    NotYetValid,
    Valid,
    Expiring,
    Expired,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotYetValid => "Not yet valid",
            Self::Valid => "Valid",
            Self::Expiring => "Expiring",
            Self::Expired => "Expired",
        }
    }
}

#[derive(Default, Serialize)]
pub struct Counts {
    pub not_yet_valid: usize,
    pub valid: usize,
    pub expiring: usize,
    pub expired: usize,
}

impl Counts {
    fn record(&mut self, status: Status) {
        *match status {
            Status::NotYetValid => &mut self.not_yet_valid,
            Status::Valid => &mut self.valid,
            Status::Expiring => &mut self.expiring,
            Status::Expired => &mut self.expired,
        } += 1;
    }
}

struct Evaluation {
    at: i64,
    horizon: i64,
}

impl Evaluation {
    fn new(evaluated_at: &str, warning_days: u16) -> Option<Self> {
        let evaluated = graph::timestamp(evaluated_at).ok()?;
        if evaluated.timestamp_subsec_nanos() != 0 {
            return None;
        }
        let at = evaluated.timestamp();
        let horizon = at.checked_add(i64::from(warning_days) * 86_400)?;
        Some(Self { at, horizon })
    }

    fn status(&self, certificate: &Certificate, expiry: i64) -> Status {
        match Window::at(certificate.not_before, certificate.not_after, self.at) {
            Window::Future => Status::NotYetValid,
            Window::Expired => Status::Expired,
            Window::Within if expiry <= self.horizon => Status::Expiring,
            Window::Within => Status::Valid,
        }
    }
}

#[derive(Serialize)]
pub struct Location {
    pub ordinal: u32,
    pub file: String,
    pub occurrence: String,
    pub workloads: Vec<u16>,
}

#[derive(Serialize)]
pub struct Row {
    pub certificate: u8,
    pub version: String,
    pub ca: bool,
    pub not_before: String,
    pub valid_through: String,
    pub expires_at: String,
    pub status: Status,
    pub locations: Vec<Location>,
}

#[derive(Serialize)]
pub struct UnreadFile {
    pub ordinal: u32,
    pub file: String,
    pub encrypted_safes: NonZeroU16,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_page: Option<BundlePage>,
    pub evaluated_at: String,
    pub warning_days: u16,
    pub expires_by: String,
    pub declarations_as_of: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub counts: Counts,
    pub certificates: Vec<Row>,
    pub files_with_unread_safes: Vec<UnreadFile>,
    pub absence_is_not_proof: bool,
}

impl Review {
    /// Evaluate only the recorded validity bounds at an explicit whole second.
    /// Workload declarations retain the effective and knowledge dates of this review.
    pub fn expiry(&self, evaluated_at: &str, warning_days: u16) -> Option<Report<'_>> {
        let evaluation = Evaluation::new(evaluated_at, warning_days)?;
        let review = self.report()?;
        let mut positions = BTreeMap::<_, Vec<_>>::new();
        let mut files_with_unread_safes = Vec::new();
        for file in review.files {
            let workloads: Vec<_> = file
                .declarations
                .active
                .iter()
                .map(|item| item.workload())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            for member in file.members() {
                positions
                    .entry(member.certificate)
                    .or_default()
                    .push(Location {
                        ordinal: file.ordinal,
                        file: file.file.clone(),
                        occurrence: member.occurrence.clone(),
                        workloads: workloads.clone(),
                    });
            }
            if let Some(encrypted_safes) = file.unread_encrypted_safes {
                files_with_unread_safes.push(UnreadFile {
                    ordinal: file.ordinal,
                    file: file.file,
                    encrypted_safes,
                });
            }
        }

        let inventory = self.proof.certificates();
        let mut counts = Counts::default();
        let mut certificates = Vec::with_capacity(positions.len());
        for (index, locations) in positions {
            let certificate = inventory.get(usize::from(index))?;
            let expiry = certificate.not_after.checked_add(1)?;
            let status = evaluation.status(certificate, expiry);
            counts.record(status);
            certificates.push(Row {
                certificate: index,
                version: format!("version.{index}"),
                ca: certificate.ca,
                not_before: instant(certificate.not_before)?,
                valid_through: instant(certificate.not_after)?,
                expires_at: instant(expiry)?,
                status,
                locations,
            });
        }
        certificates.sort_by_key(|row| {
            (
                inventory[usize::from(row.certificate)].not_after,
                row.certificate,
            )
        });
        Some(Report {
            capture: review.capture,
            outcome: review.outcome,
            bundle_page: review.bundle_page,
            evaluated_at: instant(evaluation.at)?,
            warning_days,
            expires_by: instant(evaluation.horizon)?,
            declarations_as_of: review.effective_at,
            known_at: review.known_at,
            references_through: review.references_through,
            reference_coverage: review.reference_coverage,
            counts,
            certificates,
            files_with_unread_safes,
            absence_is_not_proof: true,
        })
    }
}
