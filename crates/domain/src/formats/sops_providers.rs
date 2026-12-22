//! Redacted key-provider declarations in an encrypted SOPS document.
use super::{Format, SOPS_PROVIDER_RULE_VERSION};
use serde::{Deserialize, Serialize};
use std::ops::BitOrAssign;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Provider {
    Age = 1,
    OpenPgp = 2,
    AwsKms = 4,
    GcpKms = 8,
    AzureKeyVault = 16,
    HashicorpVault = 32,
}

impl Provider {
    pub(super) const ALL: [Self; 6] = [
        Self::Age,
        Self::OpenPgp,
        Self::AwsKms,
        Self::GcpKms,
        Self::AzureKeyVault,
        Self::HashicorpVault,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Age => "sops-age-recipient",
            Self::OpenPgp => "sops-openpgp-recipient",
            Self::AwsKms => "sops-aws-kms-recipient",
            Self::GcpKms => "sops-gcp-kms-recipient",
            Self::AzureKeyVault => "sops-azure-key-vault-recipient",
            Self::HashicorpVault => "sops-hashicorp-vault-recipient",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Providers(u8);

impl Providers {
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn insert(&mut self, provider: Provider) {
        self.0 |= provider as u8;
    }

    pub fn iter(self) -> impl Iterator<Item = Provider> {
        Provider::ALL
            .into_iter()
            .filter(move |provider| self.0 & (*provider as u8) != 0)
    }

    pub(super) fn valid_for(self, version: u32, format: Format, prefix_only: bool) -> bool {
        self.is_empty()
            || (version >= SOPS_PROVIDER_RULE_VERSION
                && format == Format::SopsDocument
                && !prefix_only)
    }
}

impl BitOrAssign for Providers {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl From<Providers> for u8 {
    fn from(providers: Providers) -> Self {
        providers.0
    }
}

impl TryFrom<u8> for Providers {
    type Error = &'static str;

    fn try_from(mask: u8) -> Result<Self, Self::Error> {
        (mask < 1 << Provider::ALL.len())
            .then_some(Self(mask))
            .ok_or("unknown SOPS provider")
    }
}
