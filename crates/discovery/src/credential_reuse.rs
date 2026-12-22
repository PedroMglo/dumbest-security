//! Compare only explicitly supplied synthetic specimens in a sealed worker.
//! The graph carries equality evidence without values or persistent identifiers.
use ds_domain::{
    credential_reuse::{CredentialKind, ReuseSlot, ReuseSnapshot, MAX_RECORDS},
    graph::timestamp,
    wire::{records, Object},
};
use ds_isolation::PipeGuard;
use serde::Deserialize;
use std::{collections::BTreeMap, num::NonZeroU16};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod literal;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use literal::compare_recorded_files;

const MAX_HEADER: usize = 8192;
const MAX_VALUE: usize = 512;
pub const MAX_INPUT: usize = MAX_HEADER + 1 + MAX_RECORDS * MAX_VALUE;

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Specimen {
    scope: NonZeroU16,
    asset: NonZeroU16,
    ordinal: NonZeroU16,
    kind: CredentialKind,
    size: NonZeroU16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema_version: u8,
    #[serde(deserialize_with = "records")]
    specimens: Vec<Specimen>,
}

pub fn inspect_pipe(guard: PipeGuard<'_>, at: &str) -> Option<ReuseSnapshot> {
    let mut input = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let size = guard.read_into(&mut input)?;
    inspect(input, size, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_file(guard: ds_isolation::LocalFileGuard<'_>, at: &str) -> Option<ReuseSnapshot> {
    let mut input = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let size = guard.read_into(&mut input)?;
    inspect(input, size, at)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn inspect_pair(
    guard: ds_isolation::LocalFilesGuard<'_>,
    captures: [&str; 2],
    at: &str,
) -> Option<ReuseSnapshot> {
    let mut earlier = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let mut later = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let [earlier_size, later_size] = guard.read_pair_into([&mut earlier, &mut later])?;
    let mut batch = Batch::new();
    batch.add(earlier, earlier_size)?;
    let split = batch.specimens.len();
    batch.add(later, later_size)?;
    ReuseSnapshot::between(at, captures, split, batch.compare(Some(split))?)
}

fn inspect(input: Zeroizing<Vec<u8>>, size: usize, at: &str) -> Option<ReuseSnapshot> {
    timestamp(at).ok()?;
    let mut batch = Batch::new();
    batch.add(input, size)?;
    ReuseSnapshot::new(at, batch.compare(None)?)
}

struct Batch {
    specimens: Vec<Specimen>,
    values: Zeroizing<Vec<u8>>,
}

impl Batch {
    fn new() -> Self {
        Self {
            specimens: Vec::with_capacity(MAX_RECORDS),
            values: Zeroizing::new(vec![0; MAX_RECORDS * MAX_VALUE]),
        }
    }

    fn add(&mut self, input: Zeroizing<Vec<u8>>, size: usize) -> Option<()> {
        if size > MAX_INPUT {
            return None;
        }
        let input_bytes = input.get(..size)?;
        let header_end = input_bytes
            .iter()
            .take(MAX_HEADER + 1)
            .position(|&b| b == b'\n')?;
        let Object(header) =
            serde_json::from_slice::<Object<Header>>(&input_bytes[..header_end]).ok()?;
        let start = self.specimens.len();
        if header.schema_version != 1
            || !(1..=MAX_RECORDS - start).contains(&header.specimens.len())
        {
            return None;
        }
        let mut body = &input_bytes[header_end + 1..];
        for (record, slot) in header
            .specimens
            .iter()
            .zip(self.values[start * MAX_VALUE..].chunks_exact_mut(MAX_VALUE))
        {
            let size = usize::from(record.size.get());
            let (value, rest) = body.split_at_checked(size)?;
            slot.get_mut(..size)?.copy_from_slice(value);
            body = rest;
        }
        if !body.is_empty() {
            return None;
        }
        self.specimens.extend(header.specimens);
        Some(())
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn add_literal(&mut self, kind: CredentialKind, value: &[u8]) -> Option<()> {
        let index = self.specimens.len();
        let size = NonZeroU16::new(value.len().try_into().ok()?)?;
        let asset = NonZeroU16::new((index + 1).try_into().ok()?)?;
        self.values
            .chunks_exact_mut(MAX_VALUE)
            .nth(index)?
            .get_mut(..value.len())?
            .copy_from_slice(value);
        self.specimens.push(Specimen {
            scope: NonZeroU16::MIN,
            asset,
            ordinal: NonZeroU16::MIN,
            kind,
            size,
        });
        Some(())
    }

    fn compare(self, split: Option<usize>) -> Option<Vec<ReuseSlot>> {
        let mut slots: Vec<ReuseSlot> = Vec::with_capacity(self.specimens.len());
        let mut scopes = BTreeMap::new();
        let mut assets = BTreeMap::new();
        let values = self.values.chunks_exact(MAX_VALUE);
        for (right, (b, right_value)) in self.specimens.iter().zip(values.clone()).enumerate() {
            let next_scope = u8::try_from(scopes.len()).ok()?;
            let scope = *scopes.entry(b.scope).or_insert(next_scope);
            let next_asset = u8::try_from(assets.len()).ok()?;
            let later_capture = split.is_some_and(|first_later| right >= first_later);
            let asset = *assets
                .entry((later_capture, b.scope, b.asset))
                .or_insert(next_asset);
            let mut representative = u8::try_from(right).ok()?;
            for (left, left_value) in values.clone().take(right).enumerate() {
                let a = self.specimens[left];
                if a.scope == b.scope
                    && a.kind == b.kind
                    && bool::from(left_value.ct_eq(right_value) & a.size.get().ct_eq(&b.size.get()))
                {
                    representative = slots[left].representative;
                }
            }
            slots.push(ReuseSlot {
                scope,
                asset,
                ordinal: b.ordinal,
                kind: b.kind,
                representative,
            });
        }
        if let Some(first_later) = split {
            let mut spans_captures = [false; MAX_RECORDS];
            for slot in &slots[first_later..] {
                let representative = usize::from(slot.representative);
                if representative < first_later {
                    spans_captures[representative] = true;
                }
            }
            for (index, slot) in slots.iter_mut().enumerate() {
                if !spans_captures[usize::from(slot.representative)] {
                    slot.representative = u8::try_from(index).ok()?;
                }
            }
        }
        Some(slots)
    }
}
