//! Resolve declared Secret volume file paths inside the supplied manifest bundle.
use super::{data_key, list, name, optional_flag, Location, Selector, Value, MAX_RECORDS};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type KnownSecrets<'keys, 'manifest> =
    BTreeMap<(&'manifest str, &'manifest str), &'keys BTreeSet<&'manifest str>>;
pub(super) type Mounts<'a> = BTreeMap<&'a str, Selection<'a>>;

#[derive(Default)]
pub(super) struct Selection<'a> {
    whole: bool,
    paths: BTreeSet<&'a str>,
    expression: bool,
}

fn optional_text<'a>(object: &'a Value, field: &str) -> Option<&'a str> {
    match object.get(field) {
        None | Some(Value::Null) => Some(""),
        Some(value) => value.text(),
    }
}

pub(super) fn collect<'a>(container: &'a Value, mounts: &mut Mounts<'a>) -> Option<()> {
    for mount in list(container, "volumeMounts")? {
        let selection = mounts.entry(name(mount.get("name")?)?).or_default();
        match (
            optional_text(mount, "subPath")?,
            optional_text(mount, "subPathExpr")?,
        ) {
            ("", "") => selection.whole = true,
            ("", _) => selection.expression = true,
            (path, "") => {
                selection.paths.insert(path);
            }
            _ => return None,
        }
    }
    Some(())
}

#[derive(Clone, Copy)]
enum SourceKind {
    Secret,
    ProjectedSecret,
}

impl SourceKind {
    fn locations(self) -> [Location; 3] {
        match self {
            Self::Secret => [
                Location::SecretVolume,
                Location::SecretVolumeSubPath,
                Location::SecretVolumeSubPathExpression,
            ],
            Self::ProjectedSecret => [
                Location::ProjectedVolume,
                Location::ProjectedVolumeSubPath,
                Location::ProjectedVolumeSubPathExpression,
            ],
        }
    }
}

fn relative_path(path: &str) -> bool {
    !path.starts_with("..")
        && !path.contains(|ch: char| ch.is_control() || ch == '\\')
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn source_refs<'a>(
    source: &'a Value,
    kind: SourceKind,
    selection: &Selection<'a>,
    namespace: &'a str,
    secrets: &KnownSecrets<'_, 'a>,
    selectors: &mut Vec<Selector<'a>>,
) -> Option<()> {
    let field = match kind {
        SourceKind::Secret => "secretName",
        SourceKind::ProjectedSecret => "name",
    };
    let name = name(source.get(field)?)?;
    let optional = optional_flag(source)?;
    let items = list(source, "items")?;
    let [whole, sub_path, expression] = kind.locations();
    let mut push = |key, location| {
        if selectors.len() >= MAX_RECORDS {
            return None;
        }
        selectors.push(Selector {
            name,
            key,
            location,
            optional,
        });
        Some(())
    };

    if items.is_empty() {
        if selection.whole {
            return push(None, whole);
        }
        let supplied = match kind {
            SourceKind::Secret => None,
            SourceKind::ProjectedSecret => secrets.get(&(namespace, name)),
        };
        for &path in &selection.paths {
            if data_key(path) && supplied.is_none_or(|keys| keys.contains(path)) {
                push(Some(path), sub_path)?;
            }
        }
    } else {
        let mut paths = BTreeSet::new();
        for item in items {
            let key = item.get("key")?.text().filter(|key| data_key(key))?;
            if selection.whole {
                push(Some(key), whole)?;
            } else if !selection.paths.is_empty() {
                let path = item
                    .get("path")?
                    .text()
                    .filter(|path| relative_path(path))?;
                if !paths.insert(path) {
                    return None;
                }
                if selection.paths.iter().any(|selected| {
                    path == *selected
                        || path
                            .strip_prefix(*selected)
                            .is_some_and(|suffix| suffix.starts_with('/'))
                }) {
                    push(Some(key), sub_path)?;
                }
            }
        }
    }
    if selection.expression && !selection.whole {
        push(None, expression)?;
    }
    Some(())
}

pub(super) fn append<'a>(
    pod: &'a Value,
    mut mounts: Mounts<'a>,
    namespace: &'a str,
    secrets: &KnownSecrets<'_, 'a>,
    selectors: &mut Vec<Selector<'a>>,
) -> Option<()> {
    let mut names = BTreeSet::new();
    for volume in list(pod, "volumes")? {
        let volume_name = name(volume.get("name")?)?;
        if !names.insert(volume_name) {
            return None;
        }
        let Some(selection) = mounts.remove(volume_name) else {
            continue;
        };
        let sources = match (volume.get("secret"), volume.get("projected")) {
            (Some(source), None) => {
                validate_selection(&selection)?;
                source_refs(
                    source,
                    SourceKind::Secret,
                    &selection,
                    namespace,
                    secrets,
                    selectors,
                )?;
                continue;
            }
            (None, Some(projected)) => {
                validate_selection(&selection)?;
                list(projected, "sources")?
            }
            (None, None) => continue,
            (Some(_), Some(_)) => return None,
        };
        for source in sources {
            let fields = source.map()?;
            if let Some(secret) = source.get("secret") {
                if fields.len() != 1 {
                    return None;
                }
                source_refs(
                    secret,
                    SourceKind::ProjectedSecret,
                    &selection,
                    namespace,
                    secrets,
                    selectors,
                )?;
            }
        }
    }
    mounts.is_empty().then_some(())
}

fn validate_selection(selection: &Selection<'_>) -> Option<()> {
    selection
        .paths
        .iter()
        .all(|path| relative_path(path))
        .then_some(())
}
