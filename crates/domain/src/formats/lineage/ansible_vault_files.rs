//! Static Ansible Vault declarations and matching file positions.
use super::{
    apply_file_evidence, CredentialValueKind, FileReference, Format, FormatEvidence, FormatLineage,
    FormatSnapshot, MAX_REFERENCES,
};
use crate::{
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    DefaultPasswordFile,
    VaultIdentity,
}

impl Origin {
    pub fn label(self) -> &'static str {
        match self {
            Self::DefaultPasswordFile => "Default password file",
            Self::VaultIdentity => "Vault identity password source",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub origin: Origin,
    pub source: FileReference,
    pub vaults: Vec<u16>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnsibleVaultFiles {
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl AnsibleVaultFiles {
    fn bindings(&self) -> impl Iterator<Item = (u16, u16, &'static str)> + '_ {
        self.declarations
            .iter()
            .enumerate()
            .flat_map(|(index, item)| {
                let workload = (index + 1) as u16;
                item.source
                    .occurrence()
                    .map(|position| {
                        (
                            workload,
                            position,
                            "synthetic.ansible-vault-password-source.v1",
                        )
                    })
                    .into_iter()
                    .chain(item.vaults.iter().map(move |&position| {
                        (workload, position, "synthetic.ansible-vault-label-match.v1")
                    }))
            })
    }

    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.bindings()
            .map(|(workload, position, _)| (workload, position))
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_REFERENCES).contains(&self.declarations.len())
            || format.samples.first()?.format() != Format::AnsibleVaultConfig
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
        {
            return None;
        }
        let valid_position = |position| (1..format.samples.len()).contains(&usize::from(position));
        let reference_label =
            FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        let has_reference = format
            .sample_evidence(0)?
            .observations
            .contains(&reference_label);
        for (index, item) in self.declarations.iter().enumerate() {
            if (item.origin == Origin::DefaultPasswordFile
                && (index != 0 || !item.vaults.is_empty()))
                || (matches!(
                    item.source,
                    FileReference::Selected { .. } | FileReference::Unselected {}
                ) && !has_reference)
                || item
                    .source
                    .occurrence()
                    .is_some_and(|position| !valid_position(position))
                || item.vaults.windows(2).any(|pair| pair[0] >= pair[1])
                || item.vaults.iter().any(|&position| {
                    !valid_position(position)
                        || item.source.occurrence() == Some(position)
                        || !matches!(
                            format.samples[usize::from(position)].format(),
                            Format::AnsibleVaultEnvelope | Format::AnsibleVaultYaml
                        )
                })
            {
                return None;
            }
        }
        Some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.bindings(),
            "observation.ansible-vault-config-source",
            "synthetic.ansible-vault-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_ansible_vault_files(
        format: FormatSnapshot,
        files: AnsibleVaultFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 47;
        lineage.ansible_vault_files = Some(files);
        lineage.canonicalized()
    }

    pub fn ansible_vault_files(&self) -> Option<&AnsibleVaultFiles> {
        self.ansible_vault_files.as_ref()
    }
}
