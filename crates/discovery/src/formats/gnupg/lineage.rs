use super::{config_value, parse, Format};
use crate::formats::{
    detect,
    selected_file_lineage::{
        file_reference, format_snapshot, project_recorded, project_selected, targets,
    },
};
use ds_domain::formats::lineage::{
    gnupg_files::{Declaration, GnuPgFiles},
    FileReference, FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

pub fn project_gnupg_lineage(
    guard: LocalFilesGuard<'_>,
    at: &str,
    home: Option<&Path>,
) -> Option<FormatLineage> {
    project_selected(guard, |samples| project(samples, at, home))
}

pub fn project_recorded_gnupg_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    at: &str,
    home: Option<&Path>,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |samples| project(samples, at, home))
}

fn resolve(value: &str, home: Option<&Path>, targets: &BTreeMap<&Path, u16>) -> FileReference {
    let path = Path::new(value);
    if value.contains(':')
        || (!path.is_absolute() && value.contains('/'))
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return FileReference::Deferred {};
    }
    file_reference(Some(value), home, targets)
}

fn project(files: &[(&Path, &[u8])], at: &str, home: Option<&Path>) -> Option<FormatLineage> {
    if home.is_some_and(|path| !path.is_absolute()) {
        return None;
    }
    let targets = targets(files)?;
    let bytes = files.first()?.1;
    let source = std::str::from_utf8(bytes).ok()?;
    let mut options = GnuPgFiles {
        no_keyring: false,
        no_default_keyring: false,
        declarations: Vec::new(),
    };
    let hint = parse(source, |keyword, role, raw| {
        match keyword {
            "no-keyring" => options.no_keyring = true,
            "no-default-keyring" => options.no_default_keyring = true,
            _ => {}
        }
        if let Some(role) = role {
            let file = config_value::assignment_value(raw)
                .map_or(FileReference::Deferred {}, |value| {
                    resolve(value, home, &targets)
                });
            options.declarations.push(Declaration { role, file });
        }
    })?;
    if hint.format != Format::GnuPgConfig {
        return None;
    }
    FormatLineage::from_gnupg_files(format_snapshot(files, detect(bytes), at)?, options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::formats::lineage::gnupg_files::FileRole;

    #[test]
    fn resolves_only_explicit_selected_files_under_the_declared_gnupg_context() {
        let at = "2026-03-01T00:00:00Z";
        let options = concat!(
            "no-default-keyring\n",
            "keyring public.kbx\n",
            "keyring /synthetic/home/public.kbx\n",
            "primary-keyring /synthetic/home/public.kbx\n",
            "trustdb-name trustdb.gpg\n",
            "keyring /synthetic/OTHER-RING-CANARY.kbx\n",
            "keyring sub/relative.kbx\n",
            "keyring /synthetic/home/../home/public.kbx\n",
            "keyring ~/public.kbx\n",
            "keyring gnupg-kbx:public.kbx\n",
            "passphrase-file /synthetic/NON-KEYRING-CANARY\n",
        );
        let files = [
            (Path::new("/synthetic/CONFIG-CANARY"), options.as_bytes()),
            (
                Path::new("/synthetic/home/public.kbx"),
                b"synthetic ring".as_slice(),
            ),
            (
                Path::new("/synthetic/home/trustdb.gpg"),
                b"synthetic trust data".as_slice(),
            ),
        ];
        let home = Path::new("/synthetic/home");
        let projection = project(&files, at, Some(home)).unwrap();
        let coverage = projection.gnupg_files().unwrap();
        assert!(coverage.no_default_keyring);
        assert_eq!(
            coverage
                .declarations
                .iter()
                .map(|declaration| (declaration.role, declaration.file))
                .collect::<Vec<_>>(),
            [
                (FileRole::Keyring, FileReference::Selected { occurrence: 1 }),
                (FileRole::Keyring, FileReference::Selected { occurrence: 1 }),
                (
                    FileRole::PrimaryKeyring,
                    FileReference::Selected { occurrence: 1 }
                ),
                (
                    FileRole::TrustDatabase,
                    FileReference::Selected { occurrence: 2 }
                ),
                (FileRole::Keyring, FileReference::Unselected {}),
                (FileRole::Keyring, FileReference::Deferred {}),
                (FileRole::Keyring, FileReference::Deferred {}),
                (FileRole::Keyring, FileReference::Deferred {}),
                (FileRole::Keyring, FileReference::Deferred {}),
            ]
        );
        assert_eq!(projection.reference_count(), 3);
        let graph = projection.graph().unwrap();
        assert_eq!(graph.graph().relationships.len(), 3);
        assert!(graph
            .graph()
            .relationships
            .iter()
            .all(|edge| edge.from_id == "sample.00"));
        let bytes = projection.encode().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(
            !text.contains("CANARY")
                && !text.contains("public.kbx")
                && !text.contains("/synthetic")
        );

        let without_home = project(&files, at, None).unwrap();
        assert_eq!(
            without_home.gnupg_files().unwrap().declarations[0].file,
            FileReference::Deferred {}
        );
        assert_eq!(without_home.reference_count(), 2);
        assert!(project(&files, at, Some(Path::new("relative"))).is_none());
        assert!(project(&[files[0], files[1], files[1]], at, Some(home)).is_none());

        let disabled = format!("no-keyring\n{options}");
        let projection = project(
            &[(files[0].0, disabled.as_bytes()), files[1], files[2]],
            at,
            Some(home),
        )
        .unwrap();
        assert!(projection.gnupg_files().unwrap().no_keyring);
        assert_eq!(projection.reference_count(), 1);
        assert_eq!(
            projection.graph().unwrap().graph().relationships[0].to_id,
            "sample.02"
        );
    }
}
