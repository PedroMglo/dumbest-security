use super::{file_position, resource_name, secret_source, Target, Value};
use crate::formats::{decode_text, dockerfile};
use ds_domain::formats::{
    lineage::{
        compose_builds::ComposeBuild,
        compose_mounts::{
            ComposeMountBinding, ComposeMountCoverage, ComposeMounts, MAX_MOUNTS_PER_SERVICE,
        },
    },
    Format, FormatSnapshot,
};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

pub(super) fn project<'a>(
    root: &Value,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
    builds: &[ComposeBuild],
    format: &FormatSnapshot,
    read: impl Fn(usize) -> &'a [u8],
) -> Option<ComposeMounts> {
    let definitions = root.get("secrets").and_then(Value::map);
    let services = root.get("services")?.map()?;
    let mut recipes = BTreeMap::new();
    let mut coverage = vec![ComposeMountCoverage::default(); services.len()];
    let mut bindings = Vec::new();
    for (index, (service, build)) in services.values().zip(builds).enumerate() {
        let ComposeBuild::Selected { occurrence } = *build else {
            continue;
        };
        let recipe = recipes.entry(occurrence).or_insert_with(|| {
            let sample = format.sample_evidence(occurrence as u8)?;
            if !sample.observations.contains(&Format::Dockerfile.label()) {
                return None;
            }
            let mut decoded = Zeroizing::new(String::new());
            let text = decode_text(read(usize::from(occurrence)), &mut decoded)?
                .trim_start_matches('\u{feff}');
            dockerfile::secret_mount_ids(text, MAX_MOUNTS_PER_SERVICE)
        });
        let Some(mounts) = recipe else {
            continue;
        };
        let grants = Grants::from_service(service)?;
        let entry = &mut coverage[index];
        entry.assessed = true;
        let mut matched = BTreeMap::new();
        for id in mounts {
            let Some(id) = id.as_deref().filter(|_| !grants.unknown_target) else {
                entry.deferred += 1;
                continue;
            };
            match grants.sources.get(id.as_str()) {
                Some(Some(source)) => {
                    match file_position(source, definitions, directory, targets) {
                        Target::Selected(occurrence) => {
                            *matched.entry(occurrence).or_insert(0) += 1
                        }
                        Target::MissingDefinition | Target::Unselected | Target::Deferred => {
                            entry.unavailable_source += 1;
                        }
                    }
                }
                Some(None) => entry.deferred += 1,
                None => entry.undeclared += 1,
            }
        }
        bindings.extend(
            matched
                .into_iter()
                .map(|(occurrence, mounts)| ComposeMountBinding {
                    workload: (index + 1) as u16,
                    occurrence,
                    mounts,
                }),
        );
    }
    Some(ComposeMounts {
        services: coverage,
        bindings,
    })
}

#[derive(Default)]
struct Grants<'a> {
    sources: BTreeMap<&'a str, Option<&'a str>>,
    unknown_target: bool,
}

impl<'a> Grants<'a> {
    fn from_service(service: &'a Value) -> Option<Self> {
        let mut grants = Self::default();
        let Some(secrets) = service.get("build").and_then(|build| build.get("secrets")) else {
            return Some(grants);
        };
        for declaration in secrets.list()? {
            let source = secret_source(declaration);
            let target = match declaration.get("target") {
                Some(target) => target.text().filter(|target| resource_name(target)),
                None => source,
            };
            let Some(target) = target else {
                grants.unknown_target = true;
                continue;
            };
            grants
                .sources
                .entry(target)
                .and_modify(|previous| {
                    if *previous != source {
                        *previous = None;
                    }
                })
                .or_insert(source);
        }
        Some(grants)
    }
}
