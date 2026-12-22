//! Project a kubeconfig's named context bindings without retaining the names.
use crate::{
    formats::{
        decode_text, detect,
        selected_file_lineage::{
            file_reference, format_snapshot, project_recorded, project_selected, targets,
        },
        Format,
    },
    manifest_document::{decode, Value},
};
use ds_domain::formats::lineage::{
    kubeconfig_files::{
        ClusterFiles, ContextFiles, EntryReference, FileSetting, KubeconfigFiles, UserFiles,
    },
    FileReference, FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

pub fn project_kubeconfig_lineage(guard: LocalFilesGuard<'_>, at: &str) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at))
}

pub fn project_recorded_kubeconfig_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| project(samples, at))
}

fn project(files: &[(&Path, &[u8])], at: &str) -> Option<FormatLineage> {
    let &(config, content) = files.first()?;
    let hint = detect(content);
    if hint.format != Format::Kubeconfig {
        return None;
    }
    let directory = config.parent()?;
    let targets = targets(files)?;
    let mut decoded = Zeroizing::new(String::new());
    let documents = decode(decode_text(content, &mut decoded)?)?;
    let [root] = documents.as_slice() else {
        return None;
    };
    let (cluster_settings, cluster_names) = entries(root, "clusters", "cluster")?;
    let (user_settings, user_names) = entries(root, "users", "user")?;
    let (context_settings, _) = entries(root, "contexts", "context")?;

    let file = |entry: &Value, path: &str, inline: Option<&str>| {
        match inline.and_then(|key| entry.get(key)) {
            Some(Value::Text(text)) if !text.trim().is_empty() => {
                return Some(FileSetting::Inline {});
            }
            None | Some(Value::Null | Value::Text(_)) => {}
            Some(_) => {
                return Some(FileSetting::File {
                    binding: FileReference::Deferred {},
                })
            }
        }
        let binding = match entry.get(path)? {
            Value::Null => FileReference::Empty {},
            value => file_reference(value.text(), Some(directory), &targets),
        };
        Some(FileSetting::File { binding })
    };
    let clusters = cluster_settings
        .into_iter()
        .map(|settings| ClusterFiles {
            authority: file(
                settings,
                "certificate-authority",
                Some("certificate-authority-data"),
            ),
        })
        .collect();
    let users = user_settings
        .into_iter()
        .map(|settings| UserFiles {
            certificate: file(
                settings,
                "client-certificate",
                Some("client-certificate-data"),
            ),
            key: file(settings, "client-key", Some("client-key-data")),
            token_file: file(settings, "tokenFile", None),
        })
        .collect();
    let contexts = context_settings
        .into_iter()
        .map(|settings| {
            Some(ContextFiles {
                cluster: entry_reference(settings.get("cluster"), &cluster_names)?,
                user: entry_reference(settings.get("user"), &user_names)?,
            })
        })
        .collect::<Option<_>>()?;

    let format = format_snapshot(files, hint, at)?;
    FormatLineage::from_kubeconfig_files(
        format,
        KubeconfigFiles {
            clusters,
            users,
            contexts,
        },
    )
}

type Names<'a> = BTreeMap<&'a str, u16>;

fn entries<'a>(
    root: &'a Value,
    collection: &str,
    settings: &str,
) -> Option<(Vec<&'a Value>, Names<'a>)> {
    let mut values = Vec::new();
    let mut names = BTreeMap::new();
    let Some(entries) = root.get(collection) else {
        return Some((values, names));
    };
    if matches!(entries, Value::Null) {
        return Some((values, names));
    }
    for (index, entry) in entries.list()?.iter().enumerate() {
        let name = entry.get("name")?.text()?;
        let settings = entry.get(settings)?;
        settings.map()?;
        if name.trim().is_empty() || names.insert(name, u16::try_from(index).ok()?).is_some() {
            return None;
        }
        values.push(settings);
    }
    Some((values, names))
}

fn entry_reference(value: Option<&Value>, names: &Names<'_>) -> Option<EntryReference> {
    let name = match value {
        None | Some(Value::Null) => return Some(EntryReference::Unset {}),
        Some(value) => value.text()?,
    };
    Some(if name.is_empty() {
        EntryReference::Unset {}
    } else if let Some(&entry) = names.get(name) {
        EntryReference::Linked { entry }
    } else {
        EntryReference::Missing {}
    })
}
