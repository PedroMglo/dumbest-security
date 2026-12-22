//! Redacted NGINX TLS declarations and their selected file occurrences.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::{NGINX_PROXY_TLS_RULE_VERSION, NGINX_SESSION_TICKET_KEY_RULE_VERSION},
    graph::{Graph, GraphError},
    scan_lineage::MAX_REFERENCES,
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BLOCKS: u16 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    TopLevel,
    Http,
    Stream,
    Server,
    Location,
}

impl Scope {
    pub fn label(self) -> &'static str {
        match self {
            Self::TopLevel => "Top level",
            Self::Http => "HTTP block",
            Self::Stream => "Stream block",
            Self::Server => "Server block",
            Self::Location => "Location block",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Certificate,
    PrivateKey,
    ClientCa,
    TrustedCa,
    RevocationList,
    KeyPassphraseFile,
    SessionTicketKey,
    ProxyCertificate,
    ProxyPrivateKey,
    ProxyTrustedCa,
    ProxyRevocationList,
    ProxyKeyPassphraseFile,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Certificate => "Server certificate",
            Self::PrivateKey => "Server private key",
            Self::ClientCa => "Client CA",
            Self::TrustedCa => "Trusted CA",
            Self::RevocationList => "Revocation list",
            Self::KeyPassphraseFile => "Key passphrase file",
            Self::SessionTicketKey => "Session ticket key file",
            Self::ProxyCertificate => "Proxy client certificate",
            Self::ProxyPrivateKey => "Proxy client private key",
            Self::ProxyTrustedCa => "Proxy trusted CA",
            Self::ProxyRevocationList => "Proxy revocation list",
            Self::ProxyKeyPassphraseFile => "Proxy key passphrase file",
        }
    }

    pub(super) fn is_proxy(self) -> bool {
        matches!(
            self,
            Self::ProxyCertificate
                | Self::ProxyPrivateKey
                | Self::ProxyTrustedCa
                | Self::ProxyRevocationList
                | Self::ProxyKeyPassphraseFile
        )
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub scope: Scope,
    /// Opening order within the fragment. Zero identifies the top level.
    #[serde(
        default,
        deserialize_with = "read_block",
        skip_serializing_if = "Option::is_none"
    )]
    pub block: Option<u16>,
    pub role: Role,
    pub file: FileReference,
}

fn read_block<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    u16::deserialize(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NginxTlsFiles {
    pub has_includes: bool,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl NginxTlsFiles {
    pub(super) fn schema_version(&self, format: &FormatSnapshot) -> u8 {
        if (1..format.samples.len()).any(|position| format.is_prefix(position)) {
            55
        } else if self.block_aware() {
            43
        } else {
            41
        }
    }

    fn block_aware(&self) -> bool {
        self.declarations
            .first()
            .is_some_and(|record| record.block.is_some())
    }

    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.declarations
            .iter()
            .filter_map(|record| {
                Some((
                    record.block.unwrap_or(0).checked_add(1)?,
                    record.file.occurrence()?,
                ))
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        ((1..=MAX_REFERENCES).contains(&self.declarations.len())
            && self.valid_blocks()
            && self.declarations.iter().all(|record| {
                if record.role == Role::SessionTicketKey {
                    record.block.is_some()
                        && record.scope != Scope::Location
                        && format.rule_version >= NGINX_SESSION_TICKET_KEY_RULE_VERSION
                } else {
                    !record.role.is_proxy()
                        || (record.block.is_some()
                            && format.rule_version >= NGINX_PROXY_TLS_RULE_VERSION)
                }
            })
            && format.samples.first()?.format() == Format::NginxTlsConfig
            && format.tree_coverage().is_none()
            && !format.is_prefix(0)
            && (self.schema_version(format) != 55 || self.block_aware())
            && self
                .targets()
                .all(|(_, position)| (1..format.samples.len()).contains(&usize::from(position))))
        .then_some(())
    }

    fn valid_blocks(&self) -> bool {
        if !self.block_aware() {
            return self
                .declarations
                .iter()
                .all(|record| record.block.is_none());
        }
        let mut blocks = BTreeMap::new();
        self.declarations.iter().all(|record| {
            record.block.is_some_and(|block| {
                block <= MAX_BLOCKS
                    && (block == 0) == (record.scope == Scope::TopLevel)
                    && *blocks.entry(block).or_insert(record.scope) == record.scope
            })
        })
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets()
                .map(|(workload, position)| (workload, position, "synthetic.nginx-tls-file.v1")),
            "observation.nginx-tls-config-source",
            "synthetic.nginx-tls-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_nginx_tls_files(format: FormatSnapshot, files: NginxTlsFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = files.schema_version(&lineage.format);
        lineage.nginx_tls_files = Some(files);
        lineage.canonicalized()
    }

    pub fn nginx_tls_files(&self) -> Option<&NginxTlsFiles> {
        self.nginx_tls_files.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        file_objects::history::Capture,
        formats::{lineage::RecordedFormatSources, CredentialValueKind},
    };

    #[test]
    fn archived_scope_only_and_block_bound_reports_keep_their_own_workloads() {
        const AT: &str = "2026-03-01T00:00:00Z";
        for (block, unrecorded, recorded, workload) in [(None, 41, 42, 1), (Some(2), 43, 44, 3)] {
            let format = FormatSnapshot::with_credential_values(
                AT,
                vec![
                    (
                        Format::NginxTlsConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::CertificateDer, Default::default()),
                ],
                None,
            )
            .unwrap();
            let report = FormatLineage::from_nginx_tls_files(
                format,
                NginxTlsFiles {
                    has_includes: false,
                    declarations: vec![Declaration {
                        scope: Scope::Server,
                        block,
                        role: Role::Certificate,
                        file: FileReference::Selected { occurrence: 1 },
                    }],
                },
            )
            .unwrap();
            assert_eq!(report.schema_version, unrecorded);
            assert_eq!(report.references[0].workload(), workload);
            assert_eq!(
                FormatLineage::decode_stored(&report.encode().unwrap()).as_ref(),
                Some(&report)
            );

            let report = report
                .with_recorded_sources(RecordedFormatSources {
                    capture: Capture {
                        sequence: 10,
                        completed_at: AT.into(),
                        complete: true,
                        profile_registry_version: 5,
                        candidates: 2,
                    },
                    ordinals: vec![1, 0],
                })
                .unwrap();
            assert_eq!(report.schema_version, recorded);
            assert_eq!(report.references[0].workload(), workload);
            let mut wire = serde_json::to_value(&report).unwrap();
            wire["schema_version"] = serde_json::json!(if recorded == 42 { 44 } else { 42 });
            assert!(FormatLineage::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
            assert_eq!(
                FormatLineage::decode_stored(&report.encode().unwrap()),
                Some(report)
            );
        }
    }
}
