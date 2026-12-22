//! A declared Google subject-token file in the explicit sample selection.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::graph::{Graph, GraphError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    #[default]
    Text,
    Json,
}

impl TokenFormat {
    pub fn file_label(self) -> &'static str {
        match self {
            Self::Text => "Subject token text file",
            Self::Json => "Subject token JSON file",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleExternalAccountFiles {
    pub token_format: TokenFormat,
    pub token_file: FileReference,
}

impl GoogleExternalAccountFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.token_file.occurrence().map(|pos| (1, pos)).into_iter()
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        (format.samples.first()?.format() == Format::GoogleExternalAccountJson
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|position| !format.is_prefix(position))
            && self.token_file != (FileReference::Empty {})
            && self
                .token_file
                .occurrence()
                .is_none_or(|position| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets()
                .map(|(workload, position)| (workload, position, "synthetic.google-token-file.v1")),
            "observation.google-external-source",
            "synthetic.google-external-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_google_external_account(
        format: FormatSnapshot,
        files: GoogleExternalAccountFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 37;
        lineage.google_external_account = Some(files);
        lineage.canonicalized()
    }

    pub fn google_external_account(&self) -> Option<&GoogleExternalAccountFiles> {
        self.google_external_account.as_ref()
    }
}
