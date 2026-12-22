//! Portable lineage for one stored scan at a pinned workload attachment cutoff.
pub mod comparison;

use super::{lineage_graph, reference_page::ReferenceSummary, Declaration, ScanLineage};
use crate::{
    coverage::Summary as Coverage,
    graph::{GraphError, ScanRun, ValidatedGraph},
    snapshot::Snapshot,
    wire::{self, Object},
    RunId,
};
use serde::{Deserialize, Serialize};

pub const MAX_BYTES: usize = super::MAX_BYTES + 256;
pub const MAX_REQUEST_BYTES: usize = 256;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    references_through: Option<i64>,
}

impl Request {
    pub fn new(references_through: Option<i64>) -> Option<Self> {
        references_through
            .is_none_or(|through| through >= 0)
            .then_some(Self {
                schema_version: 1,
                references_through,
            })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        (request.schema_version == 1).then_some(())?;
        Self::new(request.references_through)
    }

    pub fn references_through(&self) -> Option<i64> {
        self.references_through
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureLineage {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    scan: Snapshot,
    references_through: i64,
    references_receipt: Option<i64>,
    #[serde(deserialize_with = "wire::records")]
    references: Vec<Declaration>,
}

#[derive(Serialize)]
pub struct Source {
    pub scan: ScanRun,
    pub coverage: Coverage,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
}

impl CaptureLineage {
    pub fn from_stored_receipt(
        scan: Snapshot,
        through: i64,
        receipt: Option<(i64, &[u8])>,
    ) -> Option<Self> {
        if through < 0 {
            return None;
        }
        let (scan, references_receipt, references) = match receipt {
            Some((sequence, bytes)) if (1..=through).contains(&sequence) => {
                let lineage = ScanLineage::from_stored_reference_bytes(scan, bytes)?;
                (lineage.scan, Some(sequence), lineage.references)
            }
            None => {
                scan.graph().ok()?;
                (scan, None, Vec::new())
            }
            _ => return None,
        };
        Some(Self {
            schema_version: 1,
            scan,
            references_through: through,
            references_receipt,
            references,
        })
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_with_graph(bytes).map(|(snapshot, _)| snapshot)
    }

    pub fn decode_with_graph(bytes: &[u8]) -> Option<(Self, ValidatedGraph)> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(snapshot): Object<Self> = serde_json::from_slice(bytes).ok()?;
        let graph = snapshot.graph().ok()?;
        Some((snapshot, graph))
    }

    pub fn graph(&self) -> Result<ValidatedGraph, GraphError> {
        if self.schema_version != 1 || self.references_through < 0 {
            return Err(GraphError::InvalidEvidence);
        }
        let references = match self.references_receipt {
            None if self.references.is_empty() => None,
            Some(receipt)
                if (1..=self.references_through).contains(&receipt)
                    && self.references.windows(2).all(|pair| {
                        (pair[0].occurrence(), pair[0].workload())
                            < (pair[1].occurrence(), pair[1].workload())
                    }) =>
            {
                Some(self.references.as_slice())
            }
            _ => return Err(GraphError::InvalidEvidence),
        };
        lineage_graph(&self.scan, references)
    }

    pub fn source(&self) -> Source {
        Source {
            scan: self.scan.capture_run(),
            coverage: self.scan.summary().clone(),
            references_through: self.references_through,
            reference_coverage: ReferenceSummary {
                receipt: self.references_receipt,
                declared: self.references.len(),
            },
        }
    }
}

pub trait Reader {
    type Error;

    fn read_capture_lineage(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<Option<CaptureLineage>, Self::Error>;
}

pub trait Writer: Reader {
    /// Commit the declarations and make them visible at one attachment sequence.
    /// An identical retry returns the original sequence.
    fn put_lineage_with_receipt(
        &mut self,
        run: &RunId,
        lineage: &ScanLineage,
    ) -> Result<i64, Self::Error>;
}
