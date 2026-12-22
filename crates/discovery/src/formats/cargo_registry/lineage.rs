//! Resolve named dependency registry declarations inside the sealed file worker.
use super::{
    super::{
        detect,
        selected_file_lineage::{format_snapshot, project_recorded, project_selected, targets},
        Format, MAX_KEY_BYTES,
    },
    registry_name,
};
use ds_domain::{
    formats::lineage::{
        cargo_registry::{CargoRegistrySources, CredentialFile},
        FormatLineage,
    },
    scan_lineage::MAX_REFERENCES,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use serde::{
    de::{value::MapAccessDeserializer, IgnoredAny, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
};

pub fn project_cargo_registry_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, at))
}

pub fn project_recorded_cargo_registry_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, at))
}

#[derive(Deserialize)]
struct Manifest {
    package: Option<Package>,
    workspace: Option<DependencyGroups>,
    #[serde(flatten)]
    root: DependencyGroups,
    #[serde(default)]
    target: BTreeMap<String, DependencyGroups>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct DependencyGroups {
    #[serde(default)]
    dependencies: BTreeMap<String, Dependency>,
    #[serde(default)]
    dev_dependencies: BTreeMap<String, Dependency>,
    #[serde(default)]
    build_dependencies: BTreeMap<String, Dependency>,
}

impl DependencyGroups {
    fn registries(&self) -> impl Iterator<Item = &Dependency> {
        self.dependencies
            .values()
            .chain(self.dev_dependencies.values())
            .chain(self.build_dependencies.values())
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RegistryDeclaration {
    registry: Option<String>,
    registry_index: Option<IgnoredAny>,
    git: Option<IgnoredAny>,
    path: Option<IgnoredAny>,
    workspace: Option<bool>,
}

struct Dependency(RegistryDeclaration);

impl<'de> Deserialize<'de> for Dependency {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct DependencyVisitor;

        impl<'de> Visitor<'de> for DependencyVisitor {
            type Value = Dependency;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a Cargo dependency string or table")
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Dependency, E> {
                Ok(Dependency(RegistryDeclaration::default()))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Dependency, A::Error> {
                RegistryDeclaration::deserialize(MapAccessDeserializer::new(map)).map(Dependency)
            }
        }

        d.deserialize_any(DependencyVisitor)
    }
}

#[derive(Deserialize)]
struct Credentials {
    #[serde(default)]
    registries: BTreeMap<String, TokenTable>,
}

#[derive(Deserialize)]
struct TokenTable {
    #[serde(default, deserialize_with = "token_shape")]
    token: Option<TokenShape>,
}

#[derive(Clone, Copy)]
enum TokenShape {
    Empty,
    Literal,
}

fn token_shape<'de, D: Deserializer<'de>>(d: D) -> Result<Option<TokenShape>, D::Error> {
    struct TokenVisitor;
    impl Visitor<'_> for TokenVisitor {
        type Value = Option<TokenShape>;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.write_str("a Cargo token string")
        }

        fn visit_str<E: serde::de::Error>(self, token: &str) -> Result<Self::Value, E> {
            Ok(Some(if token.is_empty() {
                TokenShape::Empty
            } else {
                TokenShape::Literal
            }))
        }
    }
    d.deserialize_str(TokenVisitor)
}

enum Match {
    Selected(u16, TokenShape),
    Ambiguous,
}

fn project(files: &[(&Path, &[u8])], at: &str) -> Option<FormatLineage> {
    targets(files)?;
    let bytes = files.first()?.1;
    let hint = detect(bytes);
    if hint.format != Format::Toml {
        return None;
    }
    // Classification validates the full TOML structure and its budgets before
    // the typed readers inspect the particular fields.
    let format = format_snapshot(files, hint, at)?;
    let manifest: Manifest = decode(bytes)?;
    if manifest
        .package
        .as_ref()
        .is_none_or(|package| package.name.is_empty())
        && manifest.workspace.is_none()
    {
        return None;
    }
    let mut names = BTreeSet::new();
    for Dependency(declaration) in std::iter::once(&manifest.root)
        .chain(manifest.workspace.iter())
        .chain(manifest.target.values())
        .flat_map(DependencyGroups::registries)
    {
        let Some(name) = &declaration.registry else {
            continue;
        };
        if !registry_name(name)
            || name.len() > MAX_KEY_BYTES
            || declaration.registry_index.is_some()
            || declaration.git.is_some()
            || declaration.path.is_some()
            || declaration.workspace == Some(true)
        {
            return None;
        }
        names.insert(name.as_str());
    }
    if !(1..=MAX_REFERENCES).contains(&names.len()) {
        return None;
    }
    let mut resolved = BTreeMap::new();
    for (position, (_, bytes)) in files.iter().enumerate().skip(1) {
        let sample = format.sample_evidence(u8::try_from(position).ok()?)?;
        if sample.observations.first().copied() != Some(Format::CargoRegistryCredentials.label()) {
            return None;
        }
        let credentials: Credentials = decode(bytes)?;
        for (name, table) in credentials.registries {
            if let Some((name, shape)) = names.get(name.as_str()).copied().zip(table.token) {
                resolved
                    .entry(name)
                    .and_modify(|previous| *previous = Match::Ambiguous)
                    .or_insert(Match::Selected(position as u16, shape));
            }
        }
    }
    let mut counts = CargoRegistrySources {
        unmatched: 0,
        ambiguous: 0,
        files: Vec::new(),
    };
    let mut selected = BTreeMap::new();
    for name in names {
        match resolved.get(name) {
            None => counts.unmatched += 1,
            Some(Match::Ambiguous) => counts.ambiguous += 1,
            Some(&Match::Selected(position, shape)) => {
                let file = selected.entry(position).or_insert(CredentialFile {
                    position,
                    empty_tokens: 0,
                    literal_tokens: 0,
                });
                match shape {
                    TokenShape::Empty => file.empty_tokens += 1,
                    TokenShape::Literal => file.literal_tokens += 1,
                }
            }
        }
    }
    counts.files = selected.into_values().collect();
    FormatLineage::from_cargo_registry(format, counts)
}

fn decode<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Option<T> {
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    T::deserialize(toml::de::Deserializer::parse(text).ok()?).ok()
}
