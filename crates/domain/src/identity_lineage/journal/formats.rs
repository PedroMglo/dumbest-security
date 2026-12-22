//! Portable format evidence declarations for one immutable identity event.
use super::decode;
use crate::{
    formats::{FormatSnapshot, SampleEvidence, MAX_SAMPLES},
    graph::timestamp,
    wire::Object,
};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub run: u32,
    pub position: u8,
}

impl Source {
    fn valid(self) -> bool {
        self.run > 0 && usize::from(self.position) < MAX_SAMPLES
    }

    pub fn sample(self, snapshot: &FormatSnapshot, effective_ns: i64) -> Option<SampleEvidence> {
        let sample = snapshot.sample_evidence(self.position)?;
        let observed_ns = timestamp(&sample.observed_at).ok()?.timestamp_nanos_opt()?;
        (0..=effective_ns).contains(&observed_ns).then_some(sample)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub schema_version: u8,
    pub event: u32,
    pub prior: i64,
    pub effective_ns: i64,
    #[serde(deserialize_with = "read_source")]
    pub source: Option<Source>,
}

fn read_source<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Source>, D::Error> {
    Ok(Option::<Object<Source>>::deserialize(d)?.map(|Object(source)| source))
}

impl Command {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let command: Self = decode(bytes)?;
        command.valid().then_some(command)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.event > 0
            && self.prior >= 0
            && self.effective_ns >= 0
            && self.source.map_or(self.prior > 0, Source::valid)
    }

    pub fn effective_at(self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }
}

pub trait FormatJournal: super::Journal {
    fn declare_format(&mut self, command: Command) -> Result<i64, Self::Error>;
}
