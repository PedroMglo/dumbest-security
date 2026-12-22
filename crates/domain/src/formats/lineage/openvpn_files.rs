//! Static OpenVPN file and inline declarations in a single configuration.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::CredentialValueKind,
    graph::{Graph, GraphError},
    scan_lineage::MAX_REFERENCES,
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_CONNECTIONS: u16 = 32;

macro_rules! roles {
    ($($role:ident => ($directive:literal, $label:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Role { $($role),+ }

        impl Role {
            pub fn from_directive(directive: &str) -> Option<Self> {
                match directive { $($directive => Some(Self::$role),)+ _ => None }
            }

            pub fn label(self) -> &'static str {
                match self { $(Self::$role => $label),+ }
            }
        }
    };
}

roles! {
    Certificate => ("cert", "Certificate"),
    PrivateKey => ("key", "Private key"),
    CaCertificate => ("ca", "CA certificate"),
    ExtraCertificates => ("extra-certs", "Extra certificates"),
    Pkcs12 => ("pkcs12", "PKCS#12 bundle"),
    RevocationList => ("crl-verify", "Revocation list"),
    DhParameters => ("dh", "DH parameters"),
    TlsAuth => ("tls-auth", "TLS authentication key"),
    TlsCrypt => ("tls-crypt", "TLS encryption key"),
    TlsCryptV2 => ("tls-crypt-v2", "TLS encryption key v2"),
    StaticKey => ("secret", "Static shared key"),
    UserPassword => ("auth-user-pass", "User credentials"),
    ProxyUserPassword => ("http-proxy-user-pass", "Proxy credentials"),
    KeyPassphrase => ("askpass", "Key passphrase"),
    AuthTokenSecret => ("auth-gen-token-secret", "Authentication token key"),
}

impl Role {
    pub fn allows_prompt(self) -> bool {
        matches!(self, Self::UserPassword | Self::KeyPassphrase)
    }

    pub fn allows_inline(self) -> bool {
        !matches!(self, Self::KeyPassphrase | Self::StaticKey)
    }

    pub fn allows_connection(self) -> bool {
        matches!(self, Self::TlsAuth | Self::TlsCrypt | Self::TlsCryptV2)
    }

    pub fn contains_credentials(self) -> bool {
        !matches!(
            self,
            Self::Certificate
                | Self::CaCertificate
                | Self::ExtraCertificates
                | Self::RevocationList
                | Self::DhParameters
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum Material {
    File { reference: FileReference },
    Inline { present: bool },
    Prompt {},
    Disabled {},
}

impl Material {
    pub fn credential_kind(self, role: Role) -> Option<CredentialValueKind> {
        Some(match self {
            Self::File {
                reference: FileReference::Empty {},
            } => CredentialValueKind::Empty,
            Self::File { .. } => CredentialValueKind::Reference,
            Self::Inline { present } if role.contains_credentials() => {
                if present {
                    CredentialValueKind::Literal
                } else {
                    CredentialValueKind::Empty
                }
            }
            Self::Prompt {} => CredentialValueKind::Unclassified,
            _ => return None,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection: Option<u16>,
    pub material: Material,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnFiles {
    pub has_includes: bool,
    pub has_working_directory: bool,
    pub connections: u16,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl OpenVpnFiles {
    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.declarations
            .iter()
            .filter_map(|record| {
                let Material::File { reference } = record.material else {
                    return None;
                };
                Some((record.connection.unwrap_or(0) + 1, reference.occurrence()?))
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        let mut kinds = crate::formats::CredentialValueKinds::default();
        for declaration in &self.declarations {
            if let Some(kind) = declaration.material.credential_kind(declaration.role) {
                kinds |= kind.into();
            }
        }
        ((1..=MAX_REFERENCES).contains(&self.declarations.len())
            && self.connections <= MAX_CONNECTIONS
            && format.samples.first()?.format() == Format::OpenVpnConfig
            && format.credential_value_kinds.as_ref()?.as_slice().first() == Some(&kinds)
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|index| !format.is_prefix(index))
            && self.declarations.iter().all(|record| {
                record.connection.is_none_or(|connection| {
                    (1..=self.connections).contains(&connection) && record.role.allows_connection()
                }) && match record.material {
                    Material::File { reference } => reference.occurrence().is_none_or(|position| {
                        (1..format.samples.len()).contains(&usize::from(position))
                    }),
                    Material::Inline { .. } => record.role.allows_inline(),
                    Material::Prompt {} => record.role.allows_prompt(),
                    Material::Disabled {} => record.role == Role::DhParameters,
                }
            }))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets()
                .map(|(workload, position)| (workload, position, "synthetic.openvpn-file.v1")),
            "observation.openvpn-config-source",
            "synthetic.openvpn-config-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_openvpn_files(format: FormatSnapshot, files: OpenVpnFiles) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 51;
        lineage.openvpn_files = Some(files);
        lineage.canonicalized()
    }

    pub fn openvpn_files(&self) -> Option<&OpenVpnFiles> {
        self.openvpn_files.as_ref()
    }
}
