//! Evaluate pages supplied from one recorded PEM source and declaration receipt.
use super::{instant, Capture, Counts, Evaluation, ReferenceSummary, Review, Status};
use crate::x509::{MAX_ITEMS, MAX_PEM_BUNDLE_CERTIFICATES};
use serde::Serialize;
use std::collections::{btree_map::Entry, BTreeMap};

const MAX_PAGES: usize = (MAX_PEM_BUNDLE_CERTIFICATES as usize).div_ceil(MAX_ITEMS);
pub const MAX_BYTES: usize = MAX_PAGES * (super::super::MAX_BYTES + 1);

pub struct Bundle {
    pages: BTreeMap<u16, Review>,
    ordinal: u32,
    total: u16,
}

#[derive(Serialize)]
pub struct Position {
    pub in_file: usize,
    pub page_start: u16,
    pub version: String,
    pub ca: bool,
    pub not_before: String,
    pub valid_through: String,
    pub expires_at: String,
    pub status: Status,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub capture: &'a Capture,
    pub ordinal: u32,
    pub file: String,
    pub total_positions: u16,
    pub missing_page_starts: Vec<u16>,
    pub missing_positions: usize,
    pub evaluated_at: String,
    pub warning_days: u16,
    pub expires_by: String,
    pub declarations_as_of: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub workloads: Vec<u16>,
    pub counts: Counts,
    pub positions: Vec<Position>,
    pub absence_is_not_proof: bool,
}

impl Bundle {
    /// Decode compact, newline-delimited review snapshots from a single trusted
    /// catalog capture, accepting any order and preserving missing page ranges.
    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes
            .strip_suffix(b"\n")
            .unwrap_or(bytes)
            .split(|&byte| byte == b'\n')
            .map(Review::decode);
        let first = lines.next()??;
        let source = first.sources()?;
        let page = source.bundle_page?;
        let ordinal = source.files.first()?.ordinal;
        let mut result = Self {
            pages: BTreeMap::new(),
            ordinal,
            total: page.total,
        };
        for line in lines {
            let review = line?;
            let next = review.sources()?;
            let next_page = next.bundle_page?;
            if next.capture != source.capture
                || next.files.first()?.ordinal != ordinal
                || next_page.total != result.total
                || review.proof.observed_at() != first.proof.observed_at()
                || review.known_ns != first.known_ns
                || review.references_through != first.references_through
                || review.references != first.references
                || next_page.start == page.start
            {
                return None;
            }
            let Entry::Vacant(slot) = result.pages.entry(next_page.start) else {
                return None;
            };
            slot.insert(review);
        }
        result.pages.insert(page.start, first);
        Some(result)
    }

    pub fn declarations_as_of(&self) -> Option<String> {
        instant(self.pages.first_key_value()?.1.proof.observed_at())
    }

    pub fn report(&self, evaluated_at: &str, warning_days: u16) -> Option<Report<'_>> {
        let evaluation = Evaluation::new(evaluated_at, warning_days)?;
        let review = self.pages.first_key_value()?.1.report()?;
        let file = review.files.into_iter().next()?.file;
        let mut counts = Counts::default();
        let mut positions = Vec::new();
        for (&page_start, page) in &self.pages {
            let inventory = page.proof.certificates();
            for position in page.sources()?.positions() {
                let certificate = inventory.get(usize::from(position.certificate))?;
                let expiry = certificate.not_after.checked_add(1)?;
                let status = evaluation.status(certificate, expiry);
                counts.record(status);
                positions.push(Position {
                    in_file: position.in_file,
                    page_start,
                    version: format!("version.{}", position.certificate),
                    ca: certificate.ca,
                    not_before: instant(certificate.not_before)?,
                    valid_through: instant(certificate.not_after)?,
                    expires_at: instant(expiry)?,
                    status,
                });
            }
        }
        Some(Report {
            capture: review.capture,
            ordinal: self.ordinal,
            file,
            total_positions: self.total,
            missing_page_starts: (0..self.total)
                .step_by(MAX_ITEMS)
                .filter(|start| !self.pages.contains_key(start))
                .collect(),
            missing_positions: usize::from(self.total).checked_sub(positions.len())?,
            evaluated_at: instant(evaluation.at)?,
            warning_days,
            expires_by: instant(evaluation.horizon)?,
            declarations_as_of: review.effective_at,
            known_at: review.known_at,
            references_through: review.references_through,
            reference_coverage: review.reference_coverage,
            workloads: review.workloads,
            counts,
            positions,
            absence_is_not_proof: true,
        })
    }
}
