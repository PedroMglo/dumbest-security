//! Archive the original comparison and the exact records it was derived from.
use super::Comparison;
use crate::{wire::Object, RunId};
use serde::{Deserialize, Serialize};

pub const PAGE_SIZE: usize = 4;
pub const MAX_REQUEST_BYTES: usize = 320;
pub const MAX_BYTES: usize = super::MAX_BYTES + 512;

#[derive(PartialEq, Eq)]
pub struct Request([RunId; 3]);

impl Request {
    pub fn new([earlier, later, pair]: [RunId; 3]) -> Option<Self> {
        (earlier != later).then_some(Self([earlier, later, pair]))
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            schema_version: u8,
            earlier_configuration: String,
            later_configuration: String,
            key_pair: String,
        }
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(wire): Object<Wire> = serde_json::from_slice(bytes).ok()?;
        if wire.schema_version != 1 {
            return None;
        }
        Self::new([
            RunId::parse(&wire.earlier_configuration)?,
            RunId::parse(&wire.later_configuration)?,
            RunId::parse(&wire.key_pair)?,
        ])
    }

    pub fn runs(&self) -> [&RunId; 3] {
        self.0.each_ref()
    }
}

pub struct Stored {
    pub request: Request,
    scans: [RunId; 2],
    pub comparison: Comparison,
}

impl Stored {
    pub fn new(request: Request, scans: [RunId; 2], comparison: Comparison) -> Option<Self> {
        comparison.checked_pair()?;
        (scans[0] != scans[1]).then_some(Self {
            request,
            scans,
            comparison,
        })
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        #[derive(Serialize)]
        struct Wire<'a> {
            schema_version: u8,
            earlier_configuration: &'a str,
            later_configuration: &'a str,
            key_pair: &'a str,
            earlier_scan: &'a str,
            later_scan: &'a str,
            comparison: &'a Comparison,
        }
        let [earlier, later, pair] = self.request.runs();
        let bytes = serde_json::to_vec(&Wire {
            schema_version: 1,
            earlier_configuration: earlier.as_str(),
            later_configuration: later.as_str(),
            key_pair: pair.as_str(),
            earlier_scan: self.scans[0].as_str(),
            later_scan: self.scans[1].as_str(),
            comparison: &self.comparison,
        })
        .ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn summary(&self, run: &RunId) -> Summary {
        Summary {
            run: run.as_str().into(),
            earlier_at: self
                .comparison
                .earlier_configuration
                .format()
                .observed_at()
                .into(),
            later_at: self
                .comparison
                .later_configuration
                .format()
                .observed_at()
                .into(),
        }
    }
}

#[derive(Serialize)]
pub struct Summary {
    run: String,
    earlier_at: String,
    later_at: String,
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
    fn save_gnupg_keyring_comparison(
        &mut self,
        run: &RunId,
        request: Request,
    ) -> Result<(), Self::Error>;
    fn read_gnupg_keyring_comparison(
        &mut self,
        run: &RunId,
    ) -> Result<Option<Comparison>, Self::Error>;
    fn list_gnupg_keyring_comparisons(
        &mut self,
        after: Option<&RunId>,
    ) -> Result<Page, Self::Error>;
}
