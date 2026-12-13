//! The portable aggregate coverage record. No free text, identifiers, path,
//! content, profile names or correlation material may cross this boundary.
use crate::{ScanReport, SkipReason};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    MetadataSummary,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    mode: Mode,
    schema_version: u32,
    pub profile_registry_version: u32,
    pub visited: u64,
    pub regular_file_visits: u64,
    pub unmatched_regular_file_visits: u64,
    pub unique_candidates: u64,
    #[serde(deserialize_with = "unique_skips")]
    pub skipped: BTreeMap<SkipReason, u64>,
    pub complete_within_requested_scope: bool,
    content_examined: bool,
}
fn unique_skips<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<SkipReason, u64>, D::Error> {
    struct Skips;
    impl<'de> serde::de::Visitor<'de> for Skips {
        type Value = BTreeMap<SkipReason, u64>;
        fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
            out.write_str("unique skip reasons")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut source: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((reason, count)) = source.next_entry()? {
                if out.insert(reason, count).is_some() {
                    return Err(serde::de::Error::custom("duplicate reason"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Skips)
}
impl Summary {
    pub fn from_scan(r: &ScanReport) -> Option<Self> {
        if !r.structurally_valid() {
            return None;
        }
        Some(Self {
            mode: Mode::MetadataSummary,
            schema_version: 1,
            profile_registry_version: r.profile_registry_version,
            visited: r.visited,
            regular_file_visits: r.regular_file_visits,
            unmatched_regular_file_visits: r.unmatched_regular_file_visits,
            unique_candidates: r.candidates.len() as u64,
            skipped: r.skipped.clone(),
            complete_within_requested_scope: r.complete_within_requested_scope,
            content_examined: false,
        })
    }
    pub fn valid(&self) -> bool {
        self.schema_version == 1
            && !self.content_examined
            && (1..=crate::PROFILE_REGISTRY_VERSION).contains(&self.profile_registry_version)
            && self.visited <= 1_000_000
            && self.regular_file_visits <= self.visited
            && self.unmatched_regular_file_visits <= self.regular_file_visits
            && self.unique_candidates
                <= self.regular_file_visits - self.unmatched_regular_file_visits
            && self.complete_within_requested_scope == self.skipped.is_empty()
            && self.skipped.values().all(|n| (1..=1_000_000).contains(n))
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 4096 {
            return None;
        }
        let record: Self = serde_json::from_slice(bytes).ok()?;
        record.valid().then_some(record)
    }
}

/// Read-only port common to the local history and the isolated broker.
pub trait CoverageReader {
    type Error;
    fn coverage(&mut self, run: &crate::RunId) -> Result<Option<Summary>, Self::Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_repeated_reasons() {
        let mut report = ScanReport::default();
        report.skip(SkipReason::Symlink);
        let record = serde_json::to_string(&Summary::from_scan(&report).unwrap()).unwrap();
        assert!(Summary::decode(record.as_bytes()).is_some());
        let invalid = record.replace(r#""symlink":1"#, r#""symlink":1,"symlink":2"#);
        assert!(Summary::decode(invalid.as_bytes()).is_none());
    }
    #[test]
    fn rejects_extra_fields_and_inconsistent_counts() {
        let mut v =
            serde_json::to_value(Summary::from_scan(&ScanReport::default()).unwrap()).unwrap();
        for (name, value) in [
            ("path", serde_json::json!("SYNTHETIC-CANARY")),
            ("regular_file_visits", serde_json::json!(1)),
            ("content_examined", serde_json::json!(true)),
            ("schema_version", serde_json::json!(2)),
        ] {
            let original = v.clone();
            v[name] = value;
            assert!(Summary::decode(&serde_json::to_vec(&v).unwrap()).is_none());
            v = original;
        }
    }
}
