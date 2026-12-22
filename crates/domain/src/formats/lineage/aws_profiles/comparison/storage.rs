//! Store an AWS profile comparison with its exact format-lineage report bindings.
use super::{Alignment, Comparison, FormatLineage};
use crate::{
    formats::lineage::{aws_profiles::MAX_AWS_PROFILES, paired_references::validate_pairs},
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 4;
pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_BYTES: usize = super::MAX_BYTES + 256;

pub struct Request {
    runs: [RunId; 2],
    alignment: Alignment,
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            earlier: String,
            later: String,
            #[serde(deserialize_with = "wire::record")]
            alignment: Alignment,
        }

        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        if wire.schema_version != 1 {
            return None;
        }
        let runs = [RunId::parse(&wire.earlier)?, RunId::parse(&wire.later)?];
        if runs[0] == runs[1] {
            return None;
        }
        let mut alignment = wire.alignment;
        validate_pairs(
            &mut alignment.profiles,
            [0..MAX_AWS_PROFILES, 0..MAX_AWS_PROFILES],
        )?;
        Some(Self { runs, alignment })
    }

    pub fn runs(&self) -> &[RunId; 2] {
        &self.runs
    }
}

pub struct Stored {
    runs: [RunId; 2],
    pub comparison: Comparison,
}

impl Stored {
    pub fn new(request: &Request, [earlier, later]: [FormatLineage; 2]) -> Option<Self> {
        Some(Self {
            runs: request.runs.clone(),
            comparison: Comparison::new(earlier, later, request.alignment.clone())?,
        })
    }

    pub fn decode(
        runs: [RunId; 2],
        bytes: &[u8],
        [earlier, later]: [&FormatLineage; 2],
    ) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            earlier_report: String,
            later_report: String,
            #[serde(deserialize_with = "wire::record")]
            comparison: Comparison,
        }

        if bytes.len() > MAX_BYTES || runs[0] == runs[1] {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        if wire.schema_version != 1
            || wire.earlier_report != runs[0].as_str()
            || wire.later_report != runs[1].as_str()
            || &wire.comparison.earlier != earlier
            || &wire.comparison.later != later
        {
            return None;
        }
        let stored = Self {
            runs,
            comparison: wire.comparison,
        };
        (stored.encode()?.as_slice() == bytes).then_some(stored)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        #[derive(Serialize)]
        struct Wire<'a> {
            schema_version: u8,
            earlier_report: &'a str,
            later_report: &'a str,
            comparison: &'a Comparison,
        }
        let bytes = serde_json::to_vec(&Wire {
            schema_version: 1,
            earlier_report: self.runs[0].as_str(),
            later_report: self.runs[1].as_str(),
            comparison: &self.comparison,
        })
        .ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn matches_request(&self, request: &Request) -> bool {
        self.runs == request.runs && self.comparison.alignment == request.alignment
    }

    pub fn summary(&self, run: &RunId) -> Summary {
        Summary {
            run: run.as_str().into(),
            earlier_at: self.comparison.earlier.format().observed_at().into(),
            later_at: self.comparison.later.format().observed_at().into(),
            paired_profiles: self.comparison.alignment.profiles.len(),
        }
    }
}

#[derive(Serialize)]
pub struct Summary {
    run: String,
    earlier_at: String,
    later_at: String,
    paired_profiles: usize,
}

#[derive(Serialize)]
pub struct Page {
    schema_version: u8,
    runs: Vec<Summary>,
    next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            Some(runs.last()?.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait Store {
    type Error;
    fn save_aws_profile_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<(), Self::Error>;
    fn read_aws_profile_comparison(&self, run: &RunId) -> Result<Option<Comparison>, Self::Error>;
    fn list_aws_profile_comparisons(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
