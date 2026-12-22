//! Sensitivity observations from bounded Terraform state documents.
use super::{CredentialValueKind, CredentialValueKinds};
use ds_domain::formats::terraform_resources::TerraformResources;
use serde::{
    de::{IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::fmt;
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct State {
    #[serde(deserialize_with = "terraform_version")]
    terraform_version: bool,
    #[serde(default, deserialize_with = "export_version")]
    format_version: Option<bool>,
    version: Option<u32>,
    serial: Option<u64>,
    #[serde(default, deserialize_with = "nonempty")]
    lineage: bool,
    outputs: Option<Outputs>,
    resources: Option<Vec<RawResource>>,
    values: Option<ExportValues>,
}

#[derive(Deserialize)]
struct Output {
    #[serde(default)]
    sensitive: bool,
    #[serde(default)]
    value: ValueShape,
}

struct Outputs(CredentialValueKinds);

impl<'de> Deserialize<'de> for Outputs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct OutputMap;
        impl<'de> Visitor<'de> for OutputMap {
            type Value = Outputs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Terraform state output map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Outputs, A::Error> {
                let mut kinds = CredentialValueKinds::default();
                while let Some((_, output)) = map.next_entry::<IgnoredAny, Output>()? {
                    if output.sensitive {
                        kinds |= output.value.credential_kind().into();
                    }
                }
                Ok(Outputs(kinds))
            }
        }
        d.deserialize_map(OutputMap)
    }
}

/// Store object keys for exact matching and retain only the shape of string
/// and number values. Booleans can also be leaves of a sensitivity mask.
#[derive(Default)]
enum ValueShape {
    Null,
    Text {
        empty: bool,
    },
    Boolean(bool),
    #[default]
    Opaque,
    Object(Vec<(Zeroizing<String>, Self)>),
    Array(Vec<Self>),
}

impl ValueShape {
    fn credential_kind(&self) -> CredentialValueKind {
        use CredentialValueKind::{Empty, Literal, Unclassified};
        match self {
            Self::Null | Self::Text { empty: true } => Empty,
            Self::Text { empty: false } => Literal,
            _ => Unclassified,
        }
    }

    fn field(&self, name: &str) -> Option<&Self> {
        let Self::Object(fields) = self else {
            return None;
        };
        let index = fields
            .binary_search_by(|(key, _)| key.as_str().cmp(name))
            .ok()?;
        Some(&fields[index].1)
    }

    fn element(&self, index: usize) -> Option<&Self> {
        let Self::Array(items) = self else {
            return None;
        };
        items.get(index)
    }
}

impl<'de> Deserialize<'de> for ValueShape {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ShapeReader;
        impl<'de> Visitor<'de> for ShapeReader {
            type Value = ValueShape;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Terraform value shape")
            }
            fn visit_str<E>(self, value: &str) -> Result<ValueShape, E> {
                Ok(ValueShape::Text {
                    empty: value.is_empty(),
                })
            }
            fn visit_unit<E>(self) -> Result<ValueShape, E> {
                Ok(ValueShape::Null)
            }
            fn visit_bool<E>(self, value: bool) -> Result<ValueShape, E> {
                Ok(ValueShape::Boolean(value))
            }
            fn visit_u64<E>(self, _: u64) -> Result<ValueShape, E> {
                Ok(ValueShape::Opaque)
            }
            fn visit_i64<E>(self, _: i64) -> Result<ValueShape, E> {
                Ok(ValueShape::Opaque)
            }
            fn visit_f64<E>(self, _: f64) -> Result<ValueShape, E> {
                Ok(ValueShape::Opaque)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ValueShape, A::Error> {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((Zeroizing::new(key), map.next_value()?));
                }
                fields.sort_unstable_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));
                Ok(ValueShape::Object(fields))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ValueShape, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(ValueShape::Array(items))
            }
        }
        d.deserialize_any(ShapeReader)
    }
}

#[derive(Deserialize)]
struct RawResource {
    instances: Vec<RawInstance>,
}

#[derive(Deserialize)]
struct RawInstance {
    attributes: Option<ValueShape>,
    sensitive_attributes: Option<Vec<Vec<PathStep>>>,
}

#[derive(Deserialize)]
struct PathStep {
    #[serde(default, rename = "type")]
    kind: PathStepKind,
    #[serde(default)]
    value: PathSelector,
}

impl PathStep {
    fn select<'a>(&self, from: &'a ValueShape) -> Option<&'a ValueShape> {
        match (&self.kind, &self.value) {
            (PathStepKind::GetAttr | PathStepKind::Index, PathSelector::Key(key)) => {
                from.field(key)
            }
            (PathStepKind::Index, PathSelector::Position(index)) => from.element(*index),
            _ => None,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PathStepKind {
    GetAttr,
    Index,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Default)]
enum PathSelector {
    Key(Zeroizing<String>),
    Position(usize),
    #[default]
    Unsupported,
}

impl<'de> Deserialize<'de> for PathSelector {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct SelectorReader;
        impl<'de> Visitor<'de> for SelectorReader {
            type Value = PathSelector;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Terraform path selector")
            }
            fn visit_str<E>(self, value: &str) -> Result<PathSelector, E> {
                Ok(PathSelector::Key(Zeroizing::new(value.to_owned())))
            }
            fn visit_u64<E>(self, value: u64) -> Result<PathSelector, E> {
                Ok(usize::try_from(value)
                    .ok()
                    .map_or_else(PathSelector::default, PathSelector::Position))
            }
            fn visit_unit<E>(self) -> Result<PathSelector, E> {
                Ok(PathSelector::Unsupported)
            }
            fn visit_bool<E>(self, _: bool) -> Result<PathSelector, E> {
                Ok(PathSelector::Unsupported)
            }
            fn visit_i64<E>(self, _: i64) -> Result<PathSelector, E> {
                Ok(PathSelector::Unsupported)
            }
            fn visit_f64<E>(self, _: f64) -> Result<PathSelector, E> {
                Ok(PathSelector::Unsupported)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<PathSelector, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(PathSelector::Unsupported)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<PathSelector, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(PathSelector::Unsupported)
            }
        }
        d.deserialize_any(SelectorReader)
    }
}

#[derive(Deserialize)]
struct ExportValues {
    outputs: Option<Outputs>,
    root_module: Option<Module>,
}

#[derive(Deserialize)]
struct Module {
    #[serde(default)]
    resources: Vec<ExportResource>,
    #[serde(default)]
    child_modules: Vec<Module>,
}

impl Module {
    fn observe(&self, resources: &mut Vec<CredentialValueKinds>) -> Option<()> {
        for resource in &self.resources {
            let mut kinds = CredentialValueKinds::default();
            if let Some(mask) = &resource.sensitive_values {
                observe_mask(mask, resource.values.as_ref(), &mut kinds)?;
            }
            resources.push(kinds);
        }
        for module in &self.child_modules {
            module.observe(resources)?;
        }
        Some(())
    }
}

#[derive(Deserialize)]
struct ExportResource {
    values: Option<ValueShape>,
    sensitive_values: Option<ValueShape>,
}

fn observe_mask(
    mask: &ValueShape,
    value: Option<&ValueShape>,
    kinds: &mut CredentialValueKinds,
) -> Option<()> {
    match mask {
        ValueShape::Boolean(true) => *kinds |= selected_kind(value).into(),
        ValueShape::Boolean(false) | ValueShape::Null => {}
        ValueShape::Object(fields) => {
            for (key, child) in fields {
                observe_mask(child, value.and_then(|value| value.field(key)), kinds)?;
            }
        }
        ValueShape::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                observe_mask(child, value.and_then(|value| value.element(index)), kinds)?;
            }
        }
        _ => return None,
    }
    Some(())
}

fn selected_kind(value: Option<&ValueShape>) -> CredentialValueKind {
    value.map_or(
        CredentialValueKind::Unclassified,
        ValueShape::credential_kind,
    )
}

/// Run only after the common JSON pass has checked depth, collection sizes and duplicates.
pub(super) fn detect_validated_json(text: &str) -> Option<StateEvidence> {
    let state: State = serde_json::from_str(text).ok()?;
    if !state.terraform_version {
        return None;
    }
    let mut resource_kinds = Vec::new();
    let outputs = match (state.format_version, state.version) {
        (None, Some(4)) if state.lineage && state.serial.is_some() && state.values.is_none() => {
            for instance in state
                .resources?
                .iter()
                .flat_map(|resource| &resource.instances)
            {
                let mut kinds = CredentialValueKinds::default();
                for path in instance.sensitive_attributes.iter().flatten() {
                    let value = instance.attributes.as_ref().and_then(|root| {
                        path.iter().try_fold(root, |from, step| step.select(from))
                    });
                    kinds |= selected_kind(value).into();
                }
                resource_kinds.push(kinds);
            }
            state.outputs
        }
        (Some(true), None) if state.outputs.is_none() && state.resources.is_none() => {
            let values = state.values?;
            if values.outputs.is_none() && values.root_module.is_none() {
                return None;
            }
            if let Some(module) = &values.root_module {
                module.observe(&mut resource_kinds)?;
            }
            values.outputs
        }
        _ => return None,
    };
    let mut kinds = outputs.map_or_else(Default::default, |outputs| outputs.0);
    for &resource in &resource_kinds {
        kinds |= resource;
    }
    Some(StateEvidence {
        kinds,
        resources: TerraformResources::from_resources(resource_kinds)?,
    })
}

pub(super) struct StateEvidence {
    pub kinds: CredentialValueKinds,
    pub resources: TerraformResources,
}

fn terraform_version<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let version = Zeroizing::new(String::deserialize(d)?);
    let release = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = release.split('.');
    Ok((0..3).all(|_| parts.next().is_some_and(decimal)) && parts.next().is_none())
}

fn export_version<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let version = Option::<String>::deserialize(d)?.map(Zeroizing::new);
    Ok(version.map(|version| version.strip_prefix("1.").is_some_and(decimal)))
}

fn nonempty<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let value = Zeroizing::new(String::deserialize(d)?);
    Ok(!value.is_empty())
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}
