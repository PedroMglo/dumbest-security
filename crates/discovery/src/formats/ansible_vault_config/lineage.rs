use super::{inspect_config, Origin, VaultSource};
use crate::formats::{
    detect_with_vault_matches,
    selected_file_lineage::{file_reference, project_recorded, project_selected, targets},
    snapshot_from_hints,
};
use ds_domain::formats::lineage::{
    ansible_vault_files::{AnsibleVaultFiles, Declaration},
    FormatLineage,
};
use ds_isolation::{LocalFilesGuard, VersionedLocalFilesGuard};
use std::path::Path;

pub fn project_ansible_vault_lineage(
    guard: LocalFilesGuard<'_>,
    base: Option<&Path>,
    at: &str,
) -> Option<FormatLineage> {
    project_selected(guard, |files| project(files, base, at))
}

pub fn project_recorded_ansible_vault_lineage(
    guard: VersionedLocalFilesGuard<'_>,
    paths: &[impl AsRef<Path>],
    base: Option<&Path>,
    at: &str,
) -> Option<FormatLineage> {
    project_recorded(guard, paths, |files| project(files, base, at))
}

fn path_value<'a>(source: &VaultSource<'a>) -> Option<&'a str> {
    let value = source.value?;
    if (source.origin == Origin::VaultIdentity && value == "prompt")
        || value.contains(['\'', '"', ';', '#'])
    {
        return None;
    }
    Some(value)
}

fn project(files: &[(&Path, &[u8])], base: Option<&Path>, at: &str) -> Option<FormatLineage> {
    let config = inspect_config(std::str::from_utf8(files.first()?.1).ok()?)?;
    let targets = targets(files)?;
    let ids: Vec<_> = config
        .sources
        .iter()
        .map(|source| source.vault_id)
        .collect();
    let mut declarations: Vec<_> = config
        .sources
        .iter()
        .map(|source| Declaration {
            origin: source.origin,
            source: file_reference(path_value(source), base, &targets),
            vaults: Vec::new(),
        })
        .collect();
    let mut hints = vec![config.hint];
    for (position, &(_, bytes)) in files.iter().enumerate().skip(1) {
        let (hint, matches) = detect_with_vault_matches(bytes, &ids);
        hints.push(hint);
        for index in matches {
            declarations[index].vaults.push(position as u16);
        }
    }
    FormatLineage::from_ansible_vault_files(
        snapshot_from_hints(at, hints, None, Vec::new())?,
        AnsibleVaultFiles { declarations },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ds_domain::formats::lineage::FileReference;

    #[test]
    fn projects_only_selected_password_sources_and_matching_vault_labels() {
        let config = b"[defaults]\n\
            vault_password_file = ./default-CANARY\n\
            vault_identity_list = team-CANARY@./identity-CANARY, manual-CANARY@prompt, missing-CANARY@./unselected-CANARY\n";
        let envelope = |id: &str| format!("$ANSIBLE_VAULT;1.2;AES256;{id}\n{}\n", "a".repeat(80));
        let team = envelope("team-CANARY");
        let manual = envelope("manual-CANARY");
        let unrelated = envelope("unrelated-CANARY");
        let tagged = |key: &str, body: &str| {
            format!(
                "{key}: !vault |\n{}\n",
                body.lines()
                    .map(|line| format!("  {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        };
        let yaml = [
            tagged("first", &team),
            tagged("second", &team),
            tagged("third", &manual),
        ]
        .concat();
        let duplicate_key = format!("{yaml}first: CANARY\n");
        let unlabelled = tagged(
            "first",
            &team.replace("1.2;AES256;team-CANARY", "1.1;AES256"),
        );
        let files = [
            (Path::new("/synthetic/config"), config.as_slice()),
            (
                Path::new("/synthetic/default-CANARY"),
                b"synthetic-CANARY".as_slice(),
            ),
            (
                Path::new("/synthetic/identity-CANARY"),
                b"synthetic-CANARY".as_slice(),
            ),
            (Path::new("/synthetic/team-envelope"), team.as_bytes()),
            (Path::new("/synthetic/manual-envelope"), manual.as_bytes()),
            (
                Path::new("/synthetic/unrelated-envelope"),
                unrelated.as_bytes(),
            ),
            (Path::new("/synthetic/embedded"), yaml.as_bytes()),
            (
                Path::new("/synthetic/invalid-embedded"),
                duplicate_key.as_bytes(),
            ),
            (Path::new("/synthetic/unlabelled"), unlabelled.as_bytes()),
        ];
        let report = project(
            &files,
            Some(Path::new("/synthetic")),
            "2026-03-01T00:00:00Z",
        )
        .unwrap();
        let declared = &report.ansible_vault_files().unwrap().declarations;
        assert_eq!(declared.len(), 4);
        assert_eq!(
            declared[0].source,
            FileReference::Selected { occurrence: 1 }
        );
        assert!(declared[0].vaults.is_empty());
        assert_eq!(
            declared[1].source,
            FileReference::Selected { occurrence: 2 }
        );
        assert_eq!(declared[1].vaults, [3, 6]);
        assert_eq!(declared[2].source, FileReference::Deferred {});
        assert_eq!(declared[2].vaults, [4, 6]);
        assert_eq!(declared[3].source, FileReference::Unselected {});
        assert!(declared[3].vaults.is_empty());
        let bytes = report.encode().unwrap();
        assert!(!std::str::from_utf8(&bytes).unwrap().contains("CANARY"));
        assert_eq!(FormatLineage::decode_stored(&bytes), Some(report));
        let mut invalid: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        invalid["ansible_vault_files"]["declarations"][1]["vaults"] = serde_json::json!([7]);
        assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }

    #[test]
    fn rejects_duplicate_settings_and_leaves_indirect_sources_unresolved() {
        let at = "2026-03-01T00:00:00Z";
        let config = Path::new("/synthetic/config");
        assert!(project(
            &[(
                config,
                b"[defaults]\nvault_password_file = one\nvault_password_file = two\n"
            )],
            None,
            at,
        )
        .is_none());
        let files = [
            (config, b"[defaults]\nvault_password_file = relative\nvault_identity_list = dev@${VAULT_SOURCE}\n".as_slice()),
            (Path::new("/synthetic/relative"), b"synthetic".as_slice()),
        ];
        let report = project(&files, None, at).unwrap();
        assert!(report
            .ansible_vault_files()
            .unwrap()
            .declarations
            .iter()
            .all(|item| item.source == FileReference::Deferred {}));
    }
}
