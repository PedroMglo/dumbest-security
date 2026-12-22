//! Resolve literal service environment-file paths within the caller's selection.
use super::{literal_path, BTreeMap, Path, Value};
use ds_domain::{
    formats::lineage::{
        compose_environment::{ComposeEnvironment, EnvironmentBinding},
        environment_files::{EnvironmentFileCoverage, EnvironmentFileRequirement as Requirement},
    },
    scan_lineage::MAX_REFERENCES,
};

pub(super) fn project(
    services: &BTreeMap<String, Value>,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Option<ComposeEnvironment> {
    let mut coverage = Vec::with_capacity(services.len());
    let mut bindings = Vec::new();
    let mut remaining = MAX_REFERENCES;
    for (index, service) in services.values().enumerate() {
        let mut row = EnvironmentFileCoverage::default();
        let mut positions = BTreeMap::new();
        if service.get("extends").is_some() {
            // Effective inherited paths require another manifest.
            remaining = remaining.checked_sub(1)?;
            row.deferred = 1;
        } else if let Some(value) = service.get("env_file") {
            let declarations = value.list().map_or_else(
                || vec![value.text().map(|path| (path, Requirement::Required))],
                |entries| entries.iter().map(declaration).collect(),
            );
            remaining = remaining.checked_sub(declarations.len())?;
            for entry in declarations {
                let Some((path, requirement)) = entry.and_then(|(path, requirement)| {
                    Some((literal_path(path, directory)?, requirement))
                }) else {
                    row.deferred += 1;
                    continue;
                };
                if let Some(&occurrence) = targets.get(path.as_path()) {
                    positions
                        .entry(occurrence)
                        .and_modify(|old| {
                            if requirement == Requirement::Required {
                                *old = requirement;
                            }
                        })
                        .or_insert(requirement);
                } else {
                    match requirement {
                        Requirement::Required => row.unmatched_required += 1,
                        Requirement::Optional => row.unmatched_optional += 1,
                    }
                }
            }
        }
        coverage.push(row);
        bindings.extend(positions.into_iter().map(|(occurrence, requirement)| {
            EnvironmentBinding {
                workload: (index + 1) as u16,
                occurrence,
                requirement,
            }
        }));
    }
    Some(ComposeEnvironment {
        services: coverage,
        bindings,
    })
}

fn declaration(entry: &Value) -> Option<(&str, Requirement)> {
    if let Some(path) = entry.text() {
        return Some((path, Requirement::Required));
    }
    let fields = entry.map()?;
    if fields
        .keys()
        .any(|key| !matches!(key.as_str(), "path" | "required"))
    {
        return None;
    }
    let path = fields.get("path")?.text()?;
    let requirement = match fields.get("required") {
        None => Requirement::Required,
        Some(value) if value.boolean()? => Requirement::Required,
        Some(_) => Requirement::Optional,
    };
    Some((path, requirement))
}
