//! Ordered Git credential helper declarations in one selected configuration.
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
pub enum Scope {
    Unscoped,
    UrlScoped,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unscoped => "Unscoped",
            Self::UrlScoped => "URL scope",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum Helper {
    Reset {},
    Other {},
    Store { file: FileReference },
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub scope: Scope,
    pub helper: Helper,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GitCredentialFiles {
    pub includes_declared: bool,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl GitCredentialFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> + '_ {
        self.declarations
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                let Helper::Store { file } = item.helper else {
                    return None;
                };
                Some((u16::try_from(index + 1).ok()?, file.occurrence()?))
            })
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        if !(1..=MAX_REFERENCES).contains(&self.declarations.len())
            || format.samples.first()?.format() != Format::GitCredentialConfig
            || format.tree_coverage().is_some()
            || (0..format.samples.len()).any(|position| format.is_prefix(position))
        {
            return None;
        }
        if !self
            .targets()
            .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position)))
        {
            return None;
        }
        let reference_label =
            FormatEvidence::CredentialValue(CredentialValueKind::Reference).label();
        let has_reference = format
            .sample_evidence(0)?
            .observations
            .contains(&reference_label);
        let mut has_store = false;
        for declaration in &self.declarations {
            if let Helper::Store { file } = declaration.helper {
                has_store = true;
                match file {
                    FileReference::Empty {} => return None,
                    FileReference::Selected { .. } | FileReference::Unselected {}
                        if !has_reference =>
                    {
                        return None;
                    }
                    _ => {}
                }
            }
        }
        (!has_reference || has_store).then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets().map(|(workload, position)| {
                (workload, position, "synthetic.git-credential-store-file.v1")
            }),
            "observation.git-credential-config-source",
            "synthetic.git-credential-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_git_credential_files(
        format: FormatSnapshot,
        files: GitCredentialFiles,
    ) -> Option<Self> {
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 45;
        lineage.git_credential_files = Some(files);
        lineage.canonicalized()
    }

    pub fn git_credential_files(&self) -> Option<&GitCredentialFiles> {
        self.git_credential_files.as_ref()
    }
}
