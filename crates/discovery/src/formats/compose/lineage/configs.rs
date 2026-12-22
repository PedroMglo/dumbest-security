use super::{file_position, secret_source, Target, Value};
use ds_domain::{
    formats::lineage::{
        compose_configs::{ComposeConfigs, ConfigBinding},
        compose_secrets::ComposeUnresolved,
    },
    scan_lineage::MAX_REFERENCES,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) fn project(
    root: &Value,
    services: &BTreeMap<String, Value>,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Option<ComposeConfigs> {
    let definitions = root.get("configs");
    let mut coverage = Vec::with_capacity(services.len());
    let mut bindings = Vec::new();
    let mut declared = 0;
    for (index, service) in services.values().enumerate() {
        let mut row = ComposeUnresolved::default();
        let mut selected = BTreeSet::new();
        let requested = service.get("configs");
        if service.get("extends").is_some() {
            row.deferred = 1;
            declared += 1;
        } else if let Some(requested) = requested {
            if let Some(entries) = requested.list() {
                declared += entries.len();
                for entry in entries {
                    match target(entry, definitions, directory, targets) {
                        Target::Selected(occurrence) => {
                            selected.insert(occurrence);
                        }
                        Target::MissingDefinition => row.missing_definition += 1,
                        Target::Unselected => row.unselected_file += 1,
                        Target::Deferred => row.deferred += 1,
                    }
                }
            } else {
                row.deferred = 1;
                declared += 1;
            }
        }
        if declared > MAX_REFERENCES {
            return None;
        }
        coverage.push(row);
        bindings.extend(selected.into_iter().map(|occurrence| ConfigBinding {
            workload: (index + 1) as u16,
            occurrence,
        }));
    }
    Some(ComposeConfigs {
        services: coverage,
        bindings,
    })
}

fn target(
    entry: &Value,
    definitions: Option<&Value>,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Target {
    let Some(name) = secret_source(entry) else {
        return Target::Deferred;
    };
    let definitions = match definitions {
        Some(value) => {
            let Some(items) = value.map() else {
                return Target::Deferred;
            };
            Some(items)
        }
        None => None,
    };
    if definitions
        .and_then(|items| items.get(name))
        .is_some_and(|definition| definition.get("content").is_some())
    {
        return Target::Deferred;
    }
    file_position(name, definitions, directory, targets)
}
