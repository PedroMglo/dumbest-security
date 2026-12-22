//! Bounded comparison of declared identities in two stored captures.
use crate::{
    snapshot::{Profile, MAX_PROFILES},
    wire::{self, Object},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub const PAGE_SIZE: usize = 100;
pub const EXAMPLE_LIMIT: usize = 8;
pub const MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub schema_version: u8,
    pub first_run: u32,
    pub second_run: u32,
    pub effective_ns: i64,
    pub through: Option<i64>,
    pub after: Option<u32>,
}

impl Query {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let query: Self = super::decode(bytes)?;
        query.valid().then_some(query)
    }

    pub fn valid(self) -> bool {
        self.schema_version == 1
            && self.first_run != 0
            && self.second_run != 0
            && self.first_run != self.second_run
            && self.effective_ns >= 0
            && self.through.is_none_or(|through| through >= 0)
            && self
                .after
                .is_none_or(|after| after == 0 || self.through.is_some())
    }

    pub fn effective_at(self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }
}

pub trait Store {
    type Error;

    fn compare_captures(&self, query: Query) -> Result<Page, Self::Error>;
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub first_complete: bool,
    pub second_complete: bool,
    pub effective_ns: i64,
    pub through: i64,
    pub next_after: Option<u32>,
    #[serde(deserialize_with = "wire::records")]
    pub items: Vec<Comparison>,
    pub declarations_only: bool,
    pub absence_is_not_proof: bool,
}

impl Page {
    /// Read one comparison response from either catalog.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Response {
            schema_version: u8,
            #[serde(deserialize_with = "wire::record")]
            page: Page,
        }

        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(Response {
            schema_version,
            page,
        }) = serde_json::from_slice(bytes).ok()?;
        (schema_version == 1 && page.valid()).then_some(page)
    }

    pub fn new(
        [first_complete, second_complete]: [bool; 2],
        effective_ns: i64,
        through: i64,
    ) -> Self {
        Self {
            first_complete,
            second_complete,
            effective_ns,
            through,
            next_after: None,
            items: Vec::new(),
            declarations_only: true,
            absence_is_not_proof: true,
        }
    }

    pub fn effective_at(&self) -> String {
        super::super::snapshot::date(self.effective_ns)
    }

    fn valid(&self) -> bool {
        if self.effective_ns < 0
            || self.through < 0
            || !self.declarations_only
            || !self.absence_is_not_proof
            || self.items.len() > PAGE_SIZE
            || self.next_after.is_some_and(|after| {
                self.items.len() != PAGE_SIZE || self.items.last().map(|g| g.asset) != Some(after)
            })
        {
            return false;
        }

        let mut totals = [0; 2];
        let mut positions = [BTreeSet::new(), BTreeSet::new()];
        let mut events = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut prior_asset = 0;
        for group in &self.items {
            if group.asset <= prior_asset || (group.first.total == 0 && group.second.total == 0) {
                return false;
            }
            prior_asset = group.asset;
            for (side, members) in [&group.first, &group.second].into_iter().enumerate() {
                if !members.valid() {
                    return false;
                }
                totals[side] += members.total;
                if totals[side] > MAX_PROFILES {
                    return false;
                }
                let mut prior = None;
                for example in &members.examples {
                    let Some(ordinal) = example.ordinal() else {
                        return false;
                    };
                    if prior.is_some_and(|prior| prior >= ordinal)
                        || !positions[side].insert(ordinal)
                        || example.declared_version == 0
                        || example.event == 0
                        || !events.insert(example.event)
                        || !(1..=self.through).contains(&example.sequence)
                        || !sequences.insert(example.sequence)
                    {
                        return false;
                    }
                    prior = Some(ordinal);
                }
            }
            let expected = match (
                group.first.examples.as_slice(),
                group.second.examples.as_slice(),
            ) {
                ([first], [second]) => Some(first.declared_version == second.declared_version),
                _ => None,
            };
            if group
                .unique_pair
                .as_ref()
                .map(|pair| pair.same_declared_version)
                != expected
            {
                return false;
            }
        }
        (totals[0] + totals[1]) as i64 <= self.through
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub asset: u32,
    #[serde(deserialize_with = "wire::record")]
    pub first: Memberships,
    #[serde(deserialize_with = "wire::record")]
    pub second: Memberships,
    #[serde(deserialize_with = "named_pair")]
    pub unique_pair: Option<Pair>,
}

fn named_pair<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Pair>, D::Error> {
    Option::<Object<Pair>>::deserialize(d).map(|pair| pair.map(|Object(value)| value))
}

impl Comparison {
    pub fn new(
        asset: u32,
        [first, second]: [Memberships; 2],
        same_recorded_location: Option<bool>,
    ) -> Self {
        let unique_pair = first
            .examples
            .first()
            .zip(second.examples.first())
            .filter(|_| first.total == 1 && second.total == 1)
            .map(|(before, after)| Pair {
                same_recorded_location,
                same_declared_version: before.declared_version == after.declared_version,
            });
        Self {
            asset,
            first,
            second,
            unique_pair,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Memberships {
    pub total: usize,
    #[serde(deserialize_with = "wire::records")]
    pub examples: Vec<Example>,
    pub truncated: bool,
}

impl Memberships {
    fn valid(&self) -> bool {
        self.total <= MAX_PROFILES
            && self.examples.len() == self.total.min(EXAMPLE_LIMIT)
            && self.truncated == (self.total > EXAMPLE_LIMIT)
    }

    pub fn include(&mut self, member: Example) {
        self.total += 1;
        if self.examples.len() < EXAMPLE_LIMIT {
            self.examples.push(member);
        } else {
            self.truncated = true;
        }
    }

    pub fn counted(total: usize, examples: Vec<Example>) -> Option<Self> {
        (examples.len() == total.min(EXAMPLE_LIMIT)).then_some(Self {
            total,
            examples,
            truncated: total > EXAMPLE_LIMIT,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub occurrence: String,
    pub profile: Profile,
    pub declared_version: u32,
    pub event: u32,
    pub sequence: i64,
}

impl Example {
    fn ordinal(&self) -> Option<usize> {
        let digits = self.occurrence.strip_prefix("occ.")?;
        if digits.len() != 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let ordinal = digits.parse().ok()?;
        (ordinal < MAX_PROFILES).then_some(ordinal)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub same_recorded_location: Option<bool>,
    pub same_declared_version: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_a_full_page_of_large_values_and_bounded_examples() {
        let mut page = Page::new([true, false], i64::MAX, i64::MAX);
        for index in 0..PAGE_SIZE {
            let sides = std::array::from_fn(|side| {
                let examples = (0..EXAMPLE_LIMIT)
                    .map(|example| {
                        let ordinal = index * EXAMPLE_LIMIT + example;
                        let offset = side * PAGE_SIZE * EXAMPLE_LIMIT + ordinal;
                        Example {
                            occurrence: format!("occ.{ordinal:05}"),
                            profile: Profile::CredentialConfig,
                            declared_version: u32::MAX,
                            event: u32::MAX - offset as u32,
                            sequence: i64::MAX - offset as i64,
                        }
                    })
                    .collect();
                Memberships::counted(9, examples).unwrap()
            });
            page.items.push(Comparison::new(
                u32::MAX - (PAGE_SIZE - index) as u32,
                sides,
                None,
            ));
        }
        page.next_after = Some(u32::MAX - 1);
        let mut response = json!({"schema_version":1,"page":page});
        let mut bytes = serde_json::to_vec_pretty(&response).unwrap();
        assert_eq!(Page::decode(&bytes), Some(page));
        bytes.resize(MAX_BYTES + 1, b' ');
        assert!(Page::decode(&bytes).is_none());
        response["page"]["items"][3]["first"]["examples"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(Page::decode(&serde_json::to_vec(&response).unwrap()).is_none());
    }

    #[test]
    fn refuses_inconsistent_or_open_ended_responses() {
        let sample = |version, event| {
            json!({"total":1,"examples":[{
                "occurrence":"occ.00000","profile":"dotenv","declared_version":version,
                "event":event,"sequence":event
            }],"truncated":false})
        };
        let response = json!({"schema_version":1,"page":{
            "first_complete":true,"second_complete":false,"effective_ns":1700000000000000000i64,
            "through":2,"next_after":null,"declarations_only":true,"absence_is_not_proof":true,
            "items":[{"asset":7,"first":sample(1,1),"second":sample(2,2),
                "unique_pair":{"same_recorded_location":null,"same_declared_version":false}}]
        }});
        assert!(Page::decode(&serde_json::to_vec(&response).unwrap()).is_some());
        for (field, value) in [
            ("/schema_version", json!(2)),
            ("/page/effective_ns", json!(-1)),
            ("/page/through", json!(1)),
            ("/page/next_after", json!(7)),
            ("/page/absence_is_not_proof", json!(false)),
            ("/page/items/0/asset", json!(0)),
            ("/page/items/0/first/total", json!(2)),
            ("/page/items/0/first/truncated", json!(true)),
            (
                "/page/items/0/first/examples/0/occurrence",
                json!("occ.+0000"),
            ),
            (
                "/page/items/0/second/examples/0/occurrence",
                json!("occ.19999"),
            ),
            ("/page/items/0/second/examples/0/profile", json!("CANARY")),
            ("/page/items/0/second/examples/0/event", json!(1)),
            ("/page/items/0/second/examples/0/sequence", json!(1)),
            (
                "/page/items/0/unique_pair/same_declared_version",
                json!(true),
            ),
            ("/page/items/0/unique_pair", json!([null, false])),
            ("/page/items/0/first", json!([1, [], false])),
        ] {
            let mut corrupted = response.clone();
            *corrupted.pointer_mut(field).unwrap() = value;
            assert!(
                Page::decode(&serde_json::to_vec(&corrupted).unwrap()).is_none(),
                "{field}"
            );
        }
        let mut unknown = response.clone();
        unknown["page"]["items"][0]["first"]["examples"][0]["path"] = json!("CANARY");
        assert!(Page::decode(&serde_json::to_vec(&unknown).unwrap()).is_none());
        let positional = json!([1, response["page"]]);
        assert!(Page::decode(&serde_json::to_vec(&positional).unwrap()).is_none());
    }
}
