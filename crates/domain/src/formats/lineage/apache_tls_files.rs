//! Static Apache TLS file declarations and their selected occurrences.
use super::{
    apache_auth_files::Scope, apply_file_evidence, FileReference, Format, FormatLineage,
    FormatSnapshot,
};
use crate::{
    formats::APACHE_PROXY_TLS_RULE_VERSION,
    graph::{Graph, GraphError},
    scan_lineage::MAX_REFERENCES,
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Certificate,
    PrivateKey,
    CertificateChain,
    ClientCa,
    RevocationList,
    ProxyMachineCertificate,
    ProxyMachineCertificateChain,
    ProxyTrustedCa,
    ProxyRevocationList,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Certificate => "Server certificate",
            Self::PrivateKey => "Server private key",
            Self::CertificateChain => "Server certificate chain",
            Self::ClientCa => "Client CA",
            Self::RevocationList => "Revocation list",
            Self::ProxyMachineCertificate => "Proxy client certificate and key file",
            Self::ProxyMachineCertificateChain => "Proxy client certificate chain",
            Self::ProxyTrustedCa => "Proxy trusted CA",
            Self::ProxyRevocationList => "Proxy revocation list",
        }
    }

    fn is_proxy(self) -> bool {
        matches!(
            self,
            Self::ProxyMachineCertificate
                | Self::ProxyMachineCertificateChain
                | Self::ProxyTrustedCa
                | Self::ProxyRevocationList
        )
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub scope: Scope,
    pub role: Role,
    pub file: FileReference,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApacheTlsFiles {
    pub has_includes: bool,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl ApacheTlsFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.declarations
            .iter()
            .filter_map(|record| record.file.occurrence())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|occurrence| (1, occurrence))
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        ((1..=MAX_REFERENCES).contains(&self.declarations.len())
            && (format.rule_version >= APACHE_PROXY_TLS_RULE_VERSION
                || self
                    .declarations
                    .iter()
                    .all(|record| !record.role.is_proxy()))
            && format.samples.first()?.format() == Format::ApacheTlsConfig
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|position| !format.is_prefix(position))
            && self
                .targets()
                .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets()
                .map(|(workload, position)| (workload, position, "synthetic.apache-tls-file.v1")),
            "observation.apache-tls-config-source",
            "synthetic.apache-tls-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_apache_tls_files(format: FormatSnapshot, files: ApacheTlsFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 39;
        lineage.apache_tls_files = Some(files);
        lineage.canonicalized()
    }

    pub fn apache_tls_files(&self) -> Option<&ApacheTlsFiles> {
        self.apache_tls_files.as_ref()
    }
}
