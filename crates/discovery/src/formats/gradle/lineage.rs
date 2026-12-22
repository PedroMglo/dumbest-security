//! Resolve static Gradle file declarations against an explicitly selected set.
use super::{
    super::{
        detect,
        java_tls::{argument, is_file_store_type, other_option},
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
        Format,
    },
    inspect,
};
use ds_domain::formats::lineage::{gradle_files::GradleFiles, FileReference, FormatLineage};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::path::{Component, Path};

pub fn project_gradle_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, base))
}

pub fn project_recorded_gradle_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    base: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| project(samples, at, base))
}

fn project(files: &[(&Path, &[u8])], at: &str, base: Option<&Path>) -> Option<FormatLineage> {
    if base.is_some_and(|dir| !dir.is_absolute()) {
        return None;
    }
    let bytes = files.first()?.1;
    let hint = detect(bytes);
    if hint.format != Format::GradleProperties {
        return None;
    }
    let source = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    let targets = targets(files)?;
    let resolve = |value: &str| {
        if value.chars().any(char::is_control)
            || Path::new(value)
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return FileReference::Deferred {};
        }
        file_reference(Some(value), base, &targets)
    };
    let resolve_store = |value: &str| {
        if value.trim() == "NONE" {
            FileReference::Deferred {}
        } else {
            resolve(value)
        }
    };
    let mut system = Stores::default();
    let mut jvm = Stores::default();
    let mut signing_keyring = None;
    inspect(source, |name, value| {
        if let Some(name) = name.strip_prefix("systemProp.") {
            system.record(name, value, &resolve_store);
        } else if name == "org.gradle.jvmargs" {
            jvm = jvm_stores(value, &resolve_store).unwrap_or_default();
        } else if name == "signing.secretKeyRingFile" {
            signing_keyring = Some(resolve(value));
        }
    })?;
    let bindings = GradleFiles {
        system_key_store: system.key.finish(),
        system_trust_store: system.trust.finish(),
        jvm_key_store: jvm.key.finish(),
        jvm_trust_store: jvm.trust.finish(),
        signing_keyring,
    };
    FormatLineage::from_gradle_files(format_snapshot(files, hint, at)?, bindings)
}

#[derive(Default)]
struct StoreChoice {
    file: Option<FileReference>,
    file_type: Option<bool>,
}

impl StoreChoice {
    fn finish(self) -> Option<FileReference> {
        self.file.map(|file| {
            if self.file_type == Some(false) {
                FileReference::Deferred {}
            } else {
                file
            }
        })
    }
}

#[derive(Default)]
struct Stores {
    key: StoreChoice,
    trust: StoreChoice,
}

impl Stores {
    fn record(&mut self, name: &str, value: &str, resolve: &impl Fn(&str) -> FileReference) {
        let (choice, is_type) = match name {
            "javax.net.ssl.keyStore" => (&mut self.key, false),
            "javax.net.ssl.trustStore" => (&mut self.trust, false),
            "javax.net.ssl.keyStoreType" => (&mut self.key, true),
            "javax.net.ssl.trustStoreType" => (&mut self.trust, true),
            _ => return,
        };
        if is_type {
            choice.file_type = Some(choice.file_type.is_none() && is_file_store_type(value));
        } else {
            choice.file = Some(if choice.file.is_some() {
                FileReference::Deferred {}
            } else {
                resolve(value)
            });
        }
    }
}

fn jvm_stores(mut args: &str, resolve: &impl Fn(&str) -> FileReference) -> Option<Stores> {
    let mut stores = Stores::default();
    while let Some(argument) = argument(&mut args)? {
        let Some(property) = argument.head.strip_prefix("-D") else {
            other_option(argument.head, &mut args)?;
            continue;
        };
        let (name, value) = property.split_once('=').unwrap_or((property, ""));
        stores.record(name, argument.quoted_value.unwrap_or(value), resolve);
    }
    Some(stores)
}
