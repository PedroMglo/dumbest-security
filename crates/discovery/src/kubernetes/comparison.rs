use super::{
    decode_recorded_files, document, parse, parse_recorded, Bundle, Positions, TlsField, MAX_INPUT,
};
use ds_domain::{
    formats::lineage::RecordedFormatSources,
    graph::capture_order,
    kubernetes::{
        comparison::{CertificateMatches, Comparison, Pair, ScopeAlignment, SecretAlignment},
        recorded_sizes_fit, Id, MAX_OBJECTS,
    },
    wire::Object,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedPairSelection {
    #[serde(deserialize_with = "recorded_sources")]
    pub sources: [RecordedFormatSources; 2],
    pub slots: [Vec<usize>; 2],
}

fn recorded_sources<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<[RecordedFormatSources; 2], D::Error> {
    <[Object<RecordedFormatSources>; 2]>::deserialize(deserializer)
        .map(|pair| pair.map(|Object(source)| source))
}

impl RecordedPairSelection {
    fn validate(&self, sizes: &[usize]) -> Option<()> {
        let mut used = vec![false; sizes.len()];
        for (sources, slots) in self.sources.iter().zip(&self.slots) {
            if slots.len() != sources.ordinals.len() {
                return None;
            }
            let mut in_capture = vec![false; sizes.len()];
            for &slot in slots {
                if std::mem::replace(in_capture.get_mut(slot)?, true) {
                    return None;
                }
                *used.get_mut(slot)? = true;
            }
            if !recorded_sizes_fit(slots.iter().map(|&slot| sizes[slot] as u64)) {
                return None;
            }
        }
        used.into_iter().all(|selected| selected).then_some(())
    }
}

pub fn inspect_pair(
    guard: LocalFilesGuard<'_>,
    times: [&str; 2],
    compared_at: &str,
) -> Option<Comparison> {
    let [earlier_at, later_at] = times;
    capture_order(earlier_at, later_at, compared_at)?;
    let mut earlier = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let mut later = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let [earlier_size, later_size] = guard.read_pair_into([&mut earlier, &mut later])?;
    let earlier = document::decode(std::str::from_utf8(earlier.get(..earlier_size)?).ok()?)?;
    let later = document::decode(std::str::from_utf8(later.get(..later_size)?).ok()?)?;
    let earlier_bundle = parse(&earlier)?;
    let later_bundle = parse(&later)?;
    let mut before_positions = Positions::default();
    let mut after_positions = Positions::default();
    let earlier = earlier_bundle.project(earlier_at, &mut before_positions)?;
    let later = later_bundle.project(later_at, &mut after_positions)?;
    comparison(
        compared_at,
        [earlier, later],
        [&earlier_bundle, &later_bundle],
        [&before_positions, &after_positions],
    )
}

pub fn inspect_recorded_pair(
    guard: VersionedLocalFilesGuard<'_>,
    times: [&str; 2],
    compared_at: &str,
) -> Option<Comparison> {
    const MAX_PAIR_CONTEXT: usize = 4096;
    capture_order(times[0], times[1], compared_at)?;
    let total_size = guard.file_sizes().try_fold(0u64, u64::checked_add)?;
    if !(1..=MAX_OBJECTS).contains(&guard.file_count()) || total_size > (2 * MAX_INPUT) as u64 {
        return None;
    }
    let mut buffers =
        crate::formats::sample_buffers(guard.sample_buffer_sizes(), |_| MAX_INPUT + 1)?;
    let mut context = [0; MAX_PAIR_CONTEXT + 1];
    let (lengths, count) =
        guard.read_into_with_context(buffers.iter_mut().map(Vec::as_mut_slice), &mut context)?;
    let Object(selection): Object<RecordedPairSelection> =
        serde_json::from_slice(context.get(..count)?).ok()?;
    selection.validate(&lengths)?;
    let RecordedPairSelection {
        sources: [first, second],
        slots: [before, after],
    } = selection;
    if first.capture.sequence >= second.capture.sequence {
        return None;
    }
    capture_order(
        &first.capture.completed_at,
        &second.capture.completed_at,
        times[1],
    )?;
    let files = decode_recorded_files(&buffers, lengths)?;
    let earlier_bundle = parse_recorded(before.into_iter().map(|slot| files[slot].as_slice()))?;
    let later_bundle = parse_recorded(after.into_iter().map(|slot| files[slot].as_slice()))?;
    let mut before_positions = Positions::default();
    let mut after_positions = Positions::default();
    let before_tls = earlier_bundle.read_tls_fields()?;
    let after_tls = later_bundle.read_tls_fields()?;
    let earlier =
        earlier_bundle.project_recorded(times[0], &mut before_positions, first, &before_tls)?;
    let later =
        later_bundle.project_recorded(times[1], &mut after_positions, second, &after_tls)?;
    let comparison = comparison(
        compared_at,
        [earlier, later],
        [&earlier_bundle, &later_bundle],
        [&before_positions, &after_positions],
    )?;
    let mut matched = Vec::new();
    for pair in comparison.supplied_secret_pairs()? {
        let (Some(TlsField::Observed(before)), Some(TlsField::Observed(after))) =
            (before_tls.get(&pair.earlier), after_tls.get(&pair.later))
        else {
            continue;
        };
        let mut identical = Vec::new();
        let mut used = vec![false; after.len()];
        for (index, certificate) in before.iter().enumerate() {
            if let Some(peer) = after
                .iter()
                .enumerate()
                .position(|(slot, other)| !used[slot] && certificate.same_der(other))
            {
                used[peer] = true;
                identical.push(Pair {
                    earlier: Id::new((index + 1).try_into().ok()?)?,
                    later: Id::new((peer + 1).try_into().ok()?)?,
                });
            }
        }
        matched.push(CertificateMatches {
            secret: pair,
            identical,
        });
    }
    comparison.with_tls_certificate_matches(matched)
}

fn comparison(
    compared_at: &str,
    [earlier, later]: [super::Snapshot; 2],
    [before_bundle, after_bundle]: [&Bundle<'_>; 2],
    [before_positions, after_positions]: [&Positions<'_>; 2],
) -> Option<Comparison> {
    let scope_matches = scopes(before_positions, after_positions);
    let workload_matches = pairs(&workloads(before_bundle)?, &workloads(after_bundle)?);
    Comparison::new(compared_at, earlier, later, scope_matches, workload_matches)
}

fn pairs<K: Ord>(earlier: &BTreeMap<K, Id>, later: &BTreeMap<K, Id>) -> Vec<Pair> {
    let mut pairs: Vec<_> = earlier
        .iter()
        .filter_map(|(name, &earlier)| {
            Some(Pair {
                earlier,
                later: *later.get(name)?,
            })
        })
        .collect();
    pairs.sort_unstable_by_key(|pair| pair.earlier);
    pairs
}

fn workloads<'a>(bundle: &Bundle<'a>) -> Option<BTreeMap<super::WorkloadName<'a>, Id>> {
    bundle
        .workloads
        .iter()
        .enumerate()
        .map(|(index, workload)| {
            Some((workload.identity, Id::new(u16::try_from(index + 1).ok()?)?))
        })
        .collect()
}

fn scopes(earlier: &Positions<'_>, later: &Positions<'_>) -> Vec<ScopeAlignment> {
    let empty = BTreeMap::new();
    pairs(&earlier.scopes, &later.scopes)
        .into_iter()
        .map(|scope| {
            let secrets = pairs(
                earlier.names.get(&scope.earlier).unwrap_or(&empty),
                later.names.get(&scope.later).unwrap_or(&empty),
            )
            .into_iter()
            .map(|name| SecretAlignment {
                name,
                keys: pairs(
                    earlier
                        .keys
                        .get(&(scope.earlier, name.earlier))
                        .unwrap_or(&empty),
                    later.keys.get(&(scope.later, name.later)).unwrap_or(&empty),
                ),
            })
            .collect();
            ScopeAlignment { scope, secrets }
        })
        .collect()
}
