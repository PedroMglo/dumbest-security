//! Bounded Ansible Vault settings from a selected configuration file.
use super::{ini, CredentialValueKind, CredentialValueKinds, Format, Hint, MAX_INPUT};
use ds_domain::{formats::lineage::ansible_vault_files::Origin, scan_lineage::MAX_REFERENCES};

struct VaultSource<'a> {
    origin: Origin,
    vault_id: Option<&'a str>,
    value: Option<&'a str>,
}

struct Config<'a> {
    hint: Hint,
    sources: Vec<VaultSource<'a>>,
}

fn inspect_config(input: &str) -> Option<Config<'_>> {
    if input.len() > MAX_INPUT
        || input
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return None;
    }
    let sections = ini::parse(input.trim_start_matches('\u{feff}'), |line| {
        ini::section_body(line).filter(|name| ini::identifier(name))
    })?;
    let section = sections.iter().find(|section| section.name == "defaults")?;
    let mut sources = Vec::new();
    let mut kinds = CredentialValueKinds::default();
    if let Some(setting) = section
        .options
        .iter()
        .find(|setting| setting.key.eq_ignore_ascii_case("vault_password_file"))
    {
        let value = setting.scalar();
        kinds |= observed_kind(value).into();
        sources.push(VaultSource {
            origin: Origin::DefaultPasswordFile,
            vault_id: None,
            value,
        });
    }
    if let Some(setting) = section
        .options
        .iter()
        .find(|setting| setting.key.eq_ignore_ascii_case("vault_identity_list"))
    {
        let value = setting.scalar();
        kinds |= observed_kind(value).into();
        if let Some(list) = value.filter(|list| !list.is_empty()) {
            for entry in list.split(',') {
                if sources.len() == MAX_REFERENCES {
                    return None;
                }
                let pair = entry
                    .trim_ascii()
                    .split_once('@')
                    .filter(|(id, _)| ini::identifier(id));
                sources.push(VaultSource {
                    origin: Origin::VaultIdentity,
                    vault_id: pair.map(|(id, _)| id),
                    value: pair.map(|(_, source)| source),
                });
            }
        } else {
            sources.push(VaultSource {
                origin: Origin::VaultIdentity,
                vault_id: None,
                value,
            });
        }
    }
    (!sources.is_empty()).then(|| Config {
        hint: Hint::new(Format::AnsibleVaultConfig, kinds),
        sources,
    })
}

fn observed_kind(value: Option<&str>) -> CredentialValueKind {
    if value == Some("") {
        CredentialValueKind::Empty
    } else {
        CredentialValueKind::Reference
    }
}

pub(super) fn detect(input: &str) -> Option<Hint> {
    let config = inspect_config(input)?;
    (!config.sources.is_empty()).then_some(config.hint)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_ansible_vault_lineage, project_recorded_ansible_vault_lineage};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_vault_settings_in_whole_samples_without_a_filename() {
        let report = super::super::detect(
            b"[defaults]\nvault_password_file =\nvault_identity_list = local@prompt\n",
        );
        assert_eq!(report.format, Format::AnsibleVaultConfig);
        assert!(report
            .credential_value_kinds
            .iter()
            .eq([CredentialValueKind::Empty, CredentialValueKind::Reference]));
        let other_scope = super::super::detect(b"[other]\nvault_password_file = synthetic\n");
        assert_ne!(other_scope.format, Format::AnsibleVaultConfig);
    }
}
