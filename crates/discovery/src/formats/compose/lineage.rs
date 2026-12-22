//! Resolve Compose file declarations against a pinned selection.
mod configs;
mod environment;
mod mounts;

use super::resource_name;
use crate::{
    formats::{
        decode_text, detect,
        selected_file_lineage::{project_recorded, project_selected},
        snapshot_from_hints, Format,
    },
    manifest_document::{self, Value},
    normalize,
};
use ds_domain::{
    formats::lineage::{
        compose_builds::ComposeBuild,
        compose_secrets::{
            ComposeSecretBinding, ComposeSecretUse, ComposeSecrets, ComposeServiceCoverage,
            MAX_COMPOSE_SERVICES,
        },
        FormatLineage,
    },
    scan_lineage::MAX_REFERENCES,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ComposeBuildCapture {
    None,
    Recipe,
    Mounts,
}

pub fn project_compose_lineage(guard: LocalFilesGuard<'_>, at: &str) -> Option<FormatLineage> {
    project_compose_capture(guard, at, ComposeBuildCapture::None, false)
}

pub fn project_compose_with_builds(guard: LocalFilesGuard<'_>, at: &str) -> Option<FormatLineage> {
    project_compose_capture(guard, at, ComposeBuildCapture::Recipe, false)
}

pub fn project_compose_with_mounts(guard: LocalFilesGuard<'_>, at: &str) -> Option<FormatLineage> {
    project_compose_capture(guard, at, ComposeBuildCapture::Mounts, false)
}

pub fn project_compose_capture(
    guard: LocalFilesGuard<'_>,
    at: &str,
    build_capture: ComposeBuildCapture,
    include_environment: bool,
) -> Option<FormatLineage> {
    project_compose_with_options(
        guard,
        at,
        ComposeOptions {
            build_capture,
            include_environment,
            include_configs: false,
        },
    )
}

#[derive(Clone, Copy)]
pub struct ComposeOptions {
    pub build_capture: ComposeBuildCapture,
    pub include_environment: bool,
    pub include_configs: bool,
}

pub fn project_compose_with_options(
    guard: LocalFilesGuard<'_>,
    at: &str,
    options: ComposeOptions,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project_samples(files, at, options))
}

pub fn project_recorded_compose_capture(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[PathBuf],
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| {
        project_samples(
            files,
            at,
            ComposeOptions {
                build_capture: ComposeBuildCapture::Mounts,
                include_environment: true,
                include_configs: true,
            },
        )
    })
}

fn project_samples(
    files: &[(&Path, &[u8])],
    at: &str,
    options: ComposeOptions,
) -> Option<FormatLineage> {
    let mut hints = files.iter().map(|(_, bytes)| detect(bytes));
    let manifest = hints.next()?;
    if manifest.format != Format::ComposeManifest {
        return None;
    }
    let targets = files
        .iter()
        .enumerate()
        .skip(1)
        .map(|(position, (path, _))| (*path, position as u16))
        .collect();
    let mut decoded = Zeroizing::new(String::new());
    let (manifest_path, manifest_bytes) = files.first()?;
    let text = decode_text(manifest_bytes, &mut decoded)?;
    let document = manifest_document::decode(text)?;
    let [root] = document.as_slice() else {
        return None;
    };
    let directory = manifest_path.parent()?;
    let compose = resolve(root, directory, &targets)?;
    let format = snapshot_from_hints(at, std::iter::once(manifest).chain(hints), None, Vec::new())?;
    let services = root.get("services")?.map()?;
    let mut lineage = if options.build_capture == ComposeBuildCapture::None {
        FormatLineage::from_compose_secrets(format, compose)?
    } else {
        let builds: Vec<_> = services
            .values()
            .map(|service| build_position(service, directory, &targets))
            .collect();
        if options.build_capture == ComposeBuildCapture::Mounts {
            let mounts =
                mounts::project(root, directory, &targets, &builds, &format, |position| {
                    files[position].1
                })?;
            FormatLineage::from_compose_with_builds(format, compose, builds)?
                .with_compose_mounts(mounts)?
        } else {
            FormatLineage::from_compose_with_builds(format, compose, builds)?
        }
    };
    if options.include_environment {
        lineage = lineage
            .with_compose_environment(environment::project(services, directory, &targets)?)?;
    }
    if options.include_configs {
        lineage =
            lineage.with_compose_configs(configs::project(root, services, directory, &targets)?)?;
    }
    Some(lineage)
}

fn build_position(
    service: &Value,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> ComposeBuild {
    if service.get("extends").is_some() {
        return ComposeBuild::Deferred {};
    }
    let Some(build) = service.get("build") else {
        return ComposeBuild::Absent {};
    };
    build_path(build, directory).map_or(ComposeBuild::Deferred {}, |path| {
        targets
            .get(path.as_path())
            .map_or(ComposeBuild::Unselected {}, |&occurrence| {
                ComposeBuild::Selected { occurrence }
            })
    })
}

fn build_path(build: &Value, directory: &Path) -> Option<std::path::PathBuf> {
    let (context, recipe) = if let Some(context) = build.text() {
        (context, "Dockerfile")
    } else {
        let build = build.map()?;
        if build.contains_key("dockerfile_inline") {
            return None;
        }
        let text_or = |name, default| match build.get(name) {
            Some(value) => value.text(),
            None => Some(default),
        };
        (
            text_or("context", ".")?,
            text_or("dockerfile", "Dockerfile")?,
        )
    };
    if !local_path_text(context)
        || context.contains(':')
        || context.starts_with("github.com/")
        || context == "-"
    {
        return None;
    }
    let context = normalize(Path::new(context), directory)?;
    literal_path(recipe, &context)
}

fn resolve(
    root: &Value,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Option<ComposeSecrets> {
    let services = root.get("services")?.map()?;
    if !(1..=MAX_COMPOSE_SERVICES).contains(&services.len()) {
        return None;
    }
    let definitions = match root.get("secrets") {
        Some(secrets) => Some(secrets.map()?),
        None => None,
    };
    let mut coverage = Vec::with_capacity(services.len());
    let mut bindings = Vec::new();
    let mut declared = 0;
    for (index, (name, service)) in services.iter().enumerate() {
        if !resource_name(name) {
            return None;
        }
        let fields = service.map()?;
        let mut service_coverage = ComposeServiceCoverage::default();
        let mut matches = BTreeMap::new();
        for (requested, usage, unresolved) in [
            (
                fields.get("secrets"),
                ComposeSecretUse::Service,
                &mut service_coverage.service,
            ),
            (
                fields.get("build").and_then(|build| build.get("secrets")),
                ComposeSecretUse::Build,
                &mut service_coverage.build,
            ),
        ] {
            let Some(requested) = requested else {
                continue;
            };
            let declarations = requested.list()?;
            declared += declarations.len();
            if declared > MAX_REFERENCES {
                return None;
            }
            for declaration in declarations {
                match target_position(declaration, definitions, directory, targets) {
                    Target::Selected(occurrence) => {
                        matches
                            .entry(occurrence)
                            .and_modify(|previous| {
                                if *previous != usage {
                                    *previous = ComposeSecretUse::ServiceAndBuild;
                                }
                            })
                            .or_insert(usage);
                    }
                    Target::MissingDefinition => unresolved.missing_definition += 1,
                    Target::Unselected => unresolved.unselected_file += 1,
                    Target::Deferred => unresolved.deferred += 1,
                }
            }
        }
        coverage.push(service_coverage);
        bindings.extend(
            matches
                .into_iter()
                .map(|(occurrence, usage)| ComposeSecretBinding {
                    workload: (index + 1) as u16,
                    occurrence,
                    usage,
                }),
        );
    }
    Some(ComposeSecrets {
        services: coverage,
        bindings,
    })
}

enum Target {
    Selected(u16),
    MissingDefinition,
    Unselected,
    Deferred,
}

fn target_position(
    declaration: &Value,
    definitions: Option<&BTreeMap<String, Value>>,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Target {
    let Some(name) = secret_source(declaration) else {
        return Target::Deferred;
    };
    file_position(name, definitions, directory, targets)
}

fn secret_source(declaration: &Value) -> Option<&str> {
    declaration
        .text()
        .or_else(|| declaration.get("source")?.text())
        .filter(|name| resource_name(name))
}

fn file_position(
    name: &str,
    definitions: Option<&BTreeMap<String, Value>>,
    directory: &Path,
    targets: &BTreeMap<&Path, u16>,
) -> Target {
    let Some(definition) = definitions.and_then(|items| items.get(name)) else {
        return Target::MissingDefinition;
    };
    let Some(path) = definition
        .get("file")
        .and_then(Value::text)
        .filter(|_| {
            definition.get("environment").is_none()
                && definition
                    .get("external")
                    .is_none_or(|value| value.boolean() == Some(false))
        })
        .and_then(|path| literal_path(path, directory))
    else {
        return Target::Deferred;
    };
    targets
        .get(path.as_path())
        .copied()
        .map_or(Target::Unselected, Target::Selected)
}

fn literal_path(value: &str, directory: &Path) -> Option<std::path::PathBuf> {
    if !local_path_text(value) || value == "." || value.ends_with('/') || value.ends_with("/.") {
        return None;
    }
    normalize(Path::new(value), directory)
}

fn local_path_text(value: &str) -> bool {
    !value.contains(['$', '\\'])
        && !value.contains("://")
        && !value.chars().any(char::is_control)
        && !value.starts_with('~')
}
