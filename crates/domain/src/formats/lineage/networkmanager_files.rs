//! Redacted file and provider declarations in one NetworkManager connection profile.
use super::{apply_file_evidence, FileReference, Format, FormatLineage, FormatSnapshot};
use crate::{
    formats::{CredentialValueKind, CredentialValueKinds},
    graph::{Graph, GraphError},
    wire,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

macro_rules! file_roles {
    ($($role:ident => ($group:literal, $key:literal, $label:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Role { $($role),+ }

        impl Role {
            pub fn from_key(group: &str, key: &str) -> Option<Self> {
                match (group, key) { $(($group, $key) => Some(Self::$role),)+ _ => None }
            }

            pub fn label(self) -> &'static str {
                match self { $(Self::$role => $label,)+ }
            }
        }
    };
}

file_roles! {
    EapCa => ("802-1x", "ca-cert", "802.1X CA certificate"),
    EapCertificate => ("802-1x", "client-cert", "802.1X client certificate"),
    EapPrivateKey => ("802-1x", "private-key", "802.1X private key"),
    InnerCa => ("802-1x", "phase2-ca-cert", "Inner 802.1X CA certificate"),
    InnerCertificate => ("802-1x", "phase2-client-cert", "Inner 802.1X client certificate"),
    InnerPrivateKey => ("802-1x", "phase2-private-key", "Inner 802.1X private key"),
    OpenVpnCa => ("vpn", "ca", "OpenVPN CA certificate"),
    OpenVpnCertificate => ("vpn", "cert", "OpenVPN client certificate"),
    OpenVpnPrivateKey => ("vpn", "key", "OpenVPN private key"),
    OpenVpnTlsAuth => ("vpn", "ta", "OpenVPN TLS authentication key"),
    OpenVpnStaticKey => ("vpn", "static-key", "OpenVPN static key"),
}

impl Role {
    pub fn allows_non_file(self) -> bool {
        matches!(
            self,
            Self::EapCa
                | Self::EapCertificate
                | Self::EapPrivateKey
                | Self::InnerCa
                | Self::InnerCertificate
                | Self::InnerPrivateKey
        )
    }

    fn contains_credentials(self) -> bool {
        matches!(self, Self::EapPrivateKey | Self::InnerPrivateKey)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum Material {
    File { reference: FileReference },
    Provider {},
    Embedded {},
}

impl Material {
    pub fn credential_kind(self, role: Role) -> Option<CredentialValueKind> {
        Some(match self {
            Self::File {
                reference: FileReference::Empty {},
            } => CredentialValueKind::Empty,
            Self::File { .. } | Self::Provider {} => CredentialValueKind::Reference,
            Self::Embedded {} if role.contains_credentials() => CredentialValueKind::Literal,
            Self::Embedded {} => return None,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub role: Role,
    pub material: Material,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkManagerFiles {
    pub system_ca_certificates: bool,
    pub has_inline_credentials: bool,
    pub has_empty_credentials: bool,
    #[serde(deserialize_with = "wire::records")]
    pub declarations: Vec<Declaration>,
}

impl NetworkManagerFiles {
    pub fn credential_kinds(&self) -> CredentialValueKinds {
        let mut kinds = CredentialValueKinds::default();
        if self.has_inline_credentials {
            kinds |= CredentialValueKind::Literal.into();
        }
        if self.has_empty_credentials {
            kinds |= CredentialValueKind::Empty.into();
        }
        for declaration in &self.declarations {
            if let Some(kind) = declaration.material.credential_kind(declaration.role) {
                kinds |= kind.into();
            }
        }
        kinds
    }

    pub(super) fn targets(&self) -> impl Iterator<Item = (u16, u16)> {
        self.declarations
            .iter()
            .filter_map(|record| match record.material {
                Material::File { reference } => Some((1, reference.occurrence()?)),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    pub(super) fn validate(&self, format: &FormatSnapshot) -> Option<()> {
        (format.samples.first()?.format() == Format::NetworkManagerKeyfile
            && format.credential_value_kinds.as_ref()?.as_slice().first()
                == Some(&self.credential_kinds())
            && format.tree_coverage().is_none()
            && (0..format.samples.len()).all(|index| !format.is_prefix(index))
            && self
                .declarations
                .windows(2)
                .all(|pair| pair[0].role < pair[1].role)
            && self
                .declarations
                .iter()
                .all(|record| match record.material {
                    Material::File { reference } => reference.occurrence().is_none_or(|position| {
                        (1..format.samples.len()).contains(&usize::from(position))
                    }),
                    _ => record.role.allows_non_file(),
                }))
        .then_some(())
    }

    pub(super) fn apply_evidence(&self, graph: &mut Graph) -> Result<(), GraphError> {
        apply_file_evidence(
            graph,
            self.targets().map(|(workload, position)| {
                (workload, position, "synthetic.networkmanager-file.v1")
            }),
            "observation.networkmanager-profile-source",
            "synthetic.networkmanager-profile-source.v1",
        )
    }
}

impl FormatLineage {
    pub fn from_networkmanager_files(
        format: FormatSnapshot,
        files: NetworkManagerFiles,
    ) -> Option<Self> {
        files.validate(&format)?;
        let references = Self::at_capture(&format, files.targets())?;
        let mut lineage = Self::initial(format, references, None, None, None, None, None);
        lineage.schema_version = 53;
        lineage.networkmanager_files = Some(files);
        lineage.canonicalized()
    }

    pub fn networkmanager_files(&self) -> Option<&NetworkManagerFiles> {
        self.networkmanager_files.as_ref()
    }
}
