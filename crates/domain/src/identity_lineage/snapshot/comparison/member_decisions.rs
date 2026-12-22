//! Effective decisions for occurrences outside the selected asset at one endpoint.
use super::{Endpoint, Evidence, Occurrence};
use crate::wire::Object;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AbsentAt {
    Earlier,
    Later,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipReceipt {
    pub event: u32,
    pub sequence: i64,
    pub asset: u32,
    pub version: u32,
    pub effective_ns: i64,
    pub recorded_ns: i64,
}

impl MembershipReceipt {
    pub fn effective_at(self) -> String {
        super::super::date(self.effective_ns)
    }

    pub fn recorded_at(self) -> String {
        super::super::date(self.recorded_ns)
    }
}

fn read_receipt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<MembershipReceipt>, D::Error> {
    Ok(Option::<Object<MembershipReceipt>>::deserialize(d)?.map(|Object(receipt)| receipt))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideMembership {
    pub capture: i64,
    pub ordinal: u32,
    pub absent_at: AbsentAt,
    #[serde(deserialize_with = "read_receipt")]
    pub receipt: Option<MembershipReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MembershipDecisions {
    #[serde(deserialize_with = "read_items")]
    pub items: Option<Vec<OutsideMembership>>,
}

fn read_items<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<OutsideMembership>>, D::Error> {
    Ok(Option::<Vec<Object<OutsideMembership>>>::deserialize(d)?
        .map(|items| items.into_iter().map(|Object(item)| item).collect()))
}

#[derive(Clone, Copy)]
pub struct MembershipDecisionQuery {
    pub capture: i64,
    pub ordinal: u32,
    pub effective_ns: i64,
    pub through: i64,
}

pub(super) fn targets<T>(
    memberships: [&BTreeMap<Occurrence, T>; 2],
) -> Vec<(Occurrence, AbsentAt)> {
    let [before, after] = memberships;
    let mut keys: Vec<_> = before
        .keys()
        .filter(|key| !after.contains_key(key))
        .map(|&key| (key, AbsentAt::Later))
        .chain(
            after
                .keys()
                .filter(|key| !before.contains_key(key))
                .map(|&key| (key, AbsentAt::Earlier)),
        )
        .collect();
    keys.sort_unstable_by_key(|&(key, _)| key);
    keys
}

pub(super) fn validate(
    decisions: &MembershipDecisions,
    complete: bool,
    before: &Endpoint<'_>,
    after: &Endpoint<'_>,
    evidence: &Evidence<'_>,
) -> Option<()> {
    if !complete {
        return decisions.items.is_none().then_some(());
    }
    let items = decisions.items.as_ref()?;
    let expected = targets([&before.memberships, &after.memberships]);
    if items.len() != expected.len() {
        return None;
    }
    let mut sequences = BTreeSet::new();
    let mut event_ids = BTreeSet::new();
    for (item, (position, side)) in items.iter().zip(expected) {
        if (item.capture, item.ordinal) != position || item.absent_at != side {
            return None;
        }
        let (absent, present_sequence) = match side {
            AbsentAt::Earlier => {
                let sequence = *after.memberships.get(&position)?;
                if evidence.memberships.get(&sequence)?.1.effective_ns
                    <= before.context.effective_ns
                {
                    return None;
                }
                (before, sequence)
            }
            AbsentAt::Later => (after, *before.memberships.get(&position)?),
        };
        let Some(receipt) = item.receipt else {
            if side == AbsentAt::Later {
                return None;
            }
            continue;
        };
        if !(1..=absent.context.through).contains(&receipt.sequence)
            || !(0..=absent.context.effective_ns).contains(&receipt.effective_ns)
            || receipt.recorded_ns < 0
            || receipt.event == 0
            || receipt.asset == absent.context.asset
            || (receipt.asset == 0) != (receipt.version == 0)
            || evidence.memberships.contains_key(&receipt.sequence)
            || !sequences.insert(receipt.sequence)
            || !event_ids.insert(receipt.event)
        {
            return None;
        }
        match side {
            AbsentAt::Earlier if receipt.sequence >= present_sequence => return None,
            AbsentAt::Later
                if receipt.sequence <= present_sequence
                    || receipt.effective_ns <= before.context.effective_ns =>
            {
                return None
            }
            _ => {}
        }
    }
    Some(())
}
