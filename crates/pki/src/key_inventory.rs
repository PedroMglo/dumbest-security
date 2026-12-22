//! Batch-local identity for exactly matching public-key records.
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct KeyIndex(BTreeMap<Vec<u8>, u8>);

impl KeyIndex {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn records(&self) -> impl Iterator<Item = (&[u8], u8)> + '_ {
        self.0.iter().map(|(bytes, id)| (bytes.as_slice(), *id))
    }

    pub(super) fn observe(&mut self, blob: Vec<u8>) -> Option<u8> {
        let next = u8::try_from(self.0.len()).ok()?;
        Some(*self.0.entry(blob).or_insert(next))
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn merge(&mut self, local: Self) -> Option<Vec<u8>> {
        let mut keys: Vec<_> = local.0.into_iter().collect();
        keys.sort_unstable_by_key(|(_, local_id)| *local_id);
        keys.into_iter()
            .map(|(bytes, _)| self.observe(bytes))
            .collect()
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub(super) fn matches(&self, later: &Self) -> Vec<[u8; 2]> {
        let mut matches: Vec<_> = self
            .0
            .iter()
            .filter_map(|(blob, &earlier)| later.0.get(blob).map(|&later| [earlier, later]))
            .collect();
        matches.sort_unstable();
        matches
    }
}
