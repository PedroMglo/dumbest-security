//! Static kubeconfig shapes. Values, paths and provider arguments stay in the parser.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod files;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use files::{project_kubeconfig_lineage, project_recorded_kubeconfig_lineage};

use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};

#[derive(Clone, Copy)]
pub(super) enum Entry {
    Cluster,
    Context,
    User,
}

#[derive(Clone, Copy)]
pub(super) enum Position {
    Collection(Entry),
    Record(Entry),
    Name,
    Settings(Entry),
    Credential(CredentialValueKind),
    Provider(&'static str),
    ProviderSelector,
}

pub(super) fn collection(key: &str) -> Option<Position> {
    let entry = match key {
        "clusters" => Entry::Cluster,
        "contexts" => Entry::Context,
        "users" => Entry::User,
        _ => return None,
    };
    Some(Position::Collection(entry))
}

#[derive(Default)]
pub(super) struct Findings {
    pub config_kind: bool,
    record: bool,
    invalid: bool,
    name: bool,
    settings: bool,
    provider_selector: bool,
    pub fields: CredentialValueKinds,
}

impl Findings {
    pub fn merge(&mut self, other: Self) {
        self.config_kind |= other.config_kind;
        self.record |= other.record;
        self.invalid |= other.invalid;
        self.name |= other.name;
        self.settings |= other.settings;
        self.provider_selector |= other.provider_selector;
        self.fields |= other.fields;
    }

    pub fn recognizes(&self, v1: bool) -> bool {
        v1 && self.config_kind && self.record && !self.invalid
    }
}

impl Position {
    pub fn map_value(self, key: &str) -> Option<Self> {
        use CredentialValueKind::{Literal, Reference};
        Some(match (self, key) {
            (Self::Record(_), "name") => Self::Name,
            (Self::Record(Entry::Cluster), "cluster") => Self::Settings(Entry::Cluster),
            (Self::Record(Entry::Context), "context") => Self::Settings(Entry::Context),
            (Self::Record(Entry::User), "user") => Self::Settings(Entry::User),
            (Self::Settings(Entry::User), "token" | "password" | "client-key-data") => {
                Self::Credential(Literal)
            }
            (Self::Settings(Entry::User), "tokenFile" | "client-key") => {
                Self::Credential(Reference)
            }
            (Self::Settings(Entry::User), "auth-provider") => Self::Provider("name"),
            (Self::Settings(Entry::User), "exec") => Self::Provider("command"),
            (Self::Provider(selector), key) if selector == key => Self::ProviderSelector,
            _ => return None,
        })
    }

    pub fn sequence_value(self) -> Option<Self> {
        match self {
            Self::Collection(entry) => Some(Self::Record(entry)),
            _ => None,
        }
    }

    pub fn scalar(self, kind: CredentialValueKind) -> Findings {
        use CredentialValueKind::Empty;
        let mut findings = Findings::default();
        match self {
            Self::Collection(_) => findings.invalid = kind != Empty,
            Self::Record(_) => findings.invalid = true,
            Self::Credential(_) | Self::Provider(_) => findings.fields = kind.into(),
            _ => {}
        }
        findings
    }

    pub fn text(self, value: &str) -> Findings {
        use CredentialValueKind::{Empty, Unclassified};
        let nonempty = !value.trim().is_empty();
        match self {
            Self::Name => Findings {
                name: nonempty,
                ..Findings::default()
            },
            Self::ProviderSelector => Findings {
                provider_selector: nonempty,
                ..Findings::default()
            },
            Self::Credential(kind) => self.scalar(if nonempty { kind } else { Empty }),
            _ => self.scalar(Unclassified),
        }
    }

    pub fn sequence(self) -> Findings {
        if matches!(self, Self::Collection(_)) {
            Findings::default()
        } else {
            self.scalar(CredentialValueKind::Unclassified)
        }
    }

    pub fn finish_mapping(self, findings: Findings) -> Findings {
        use CredentialValueKind::{Reference, Unclassified};
        match self {
            Self::Record(_) => {
                let record = findings.name && findings.settings;
                Findings {
                    record,
                    invalid: !record || findings.invalid,
                    fields: if record {
                        findings.fields
                    } else {
                        CredentialValueKinds::default()
                    },
                    ..Findings::default()
                }
            }
            Self::Settings(_) => Findings {
                settings: true,
                ..findings
            },
            Self::Provider(_) => Findings {
                fields: if findings.provider_selector {
                    Reference
                } else {
                    Unclassified
                }
                .into(),
                ..Findings::default()
            },
            _ => self.scalar(Unclassified),
        }
    }
}
