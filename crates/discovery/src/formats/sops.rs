//! Recognize bounded SOPS JSON and YAML metadata without opening sealed values.
use super::{credential_patterns, Format, Hint};
use ds_domain::formats::{
    sops_providers::{Provider, Providers},
    CredentialPatterns, CredentialValueKinds,
};

const WRAPPER: &str = "ENC[AES256_GCM,";

#[derive(Clone, Copy)]
pub(super) enum Position {
    Root,
    Metadata,
    Mac,
    Version,
    KeyGroups,
    KeyGroup,
    ProviderList(Provider),
    ProviderEntry(Provider),
    Selector,
    WrappedKey,
    Value { authorization: bool },
    Ignored,
}

impl Position {
    pub(super) fn root(text: &str) -> Option<Self> {
        text.contains(WRAPPER).then_some(Self::Root)
    }

    pub(super) fn map_value(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "sops") => Self::Metadata,
            (Self::Metadata, "mac") => Self::Mac,
            (Self::Metadata, "version") => Self::Version,
            (Self::Metadata, "key_groups") => Self::KeyGroups,
            (Self::Metadata | Self::KeyGroup, _) => {
                provider(key).map_or(Self::Ignored, Self::ProviderList)
            }
            (Self::ProviderEntry(_), "enc") => Self::WrappedKey,
            (Self::ProviderEntry(provider), _) if key == selector_field(provider) => Self::Selector,
            (Self::Root | Self::Value { .. }, _) => Self::Value {
                authorization: key.eq_ignore_ascii_case("authorization"),
            },
            _ => Self::Ignored,
        }
    }

    pub(super) fn sequence_value(self) -> Self {
        match self {
            Self::KeyGroups => Self::KeyGroup,
            Self::ProviderList(provider) => Self::ProviderEntry(provider),
            Self::Value { .. } => Self::Value {
                authorization: false,
            },
            _ => Self::Ignored,
        }
    }

    pub(super) fn observes_text(self) -> bool {
        matches!(
            self,
            Self::Mac | Self::Version | Self::Value { .. } | Self::Selector | Self::WrappedKey
        )
    }
}

#[derive(Default)]
pub(super) struct Evidence {
    pub(super) cleartext_kinds: CredentialValueKinds,
    patterns: CredentialPatterns,
    mac: bool,
    version: bool,
    sealed_value: bool,
    providers: Providers,
    selector: bool,
    wrapped_key: bool,
}

impl Evidence {
    pub(super) fn text(&mut self, position: Position, value: &str) {
        match position {
            Position::Mac => self.mac = sealed_type(value) == Some("str"),
            Position::Version => self.version = release_number(value),
            Position::Selector => self.selector = !value.trim().is_empty(),
            Position::WrappedKey => self.wrapped_key = !value.trim().is_empty(),
            Position::Value { authorization } => {
                self.sealed_value = sealed_type(value).is_some();
                if value.trim_start().starts_with("ENC[") {
                    self.cleartext_kinds = CredentialValueKinds::default();
                } else {
                    self.patterns = credential_patterns::detect(value);
                    if let Some(pattern) = authorization
                        .then(|| credential_patterns::authorization_value(value))
                        .flatten()
                    {
                        self.patterns.insert(pattern);
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.cleartext_kinds |= other.cleartext_kinds;
        for pattern in other.patterns.iter() {
            self.patterns.insert(pattern);
        }
        self.mac |= other.mac;
        self.version |= other.version;
        self.sealed_value |= other.sealed_value;
        self.providers |= other.providers;
        self.selector |= other.selector;
        self.wrapped_key |= other.wrapped_key;
    }

    pub(super) fn finish_mapping(&mut self, position: Position) {
        if let Position::ProviderEntry(provider) = position {
            if self.selector && self.wrapped_key {
                self.providers.insert(provider);
            }
            self.selector = false;
            self.wrapped_key = false;
        }
    }

    pub(super) fn hint(&self) -> Option<Hint> {
        (self.mac && self.version && self.sealed_value).then(|| {
            let mut hint = Hint::new(Format::SopsDocument, self.cleartext_kinds);
            hint.credential_patterns = self.patterns;
            hint.sops_providers = self.providers;
            hint
        })
    }
}

fn provider(key: &str) -> Option<Provider> {
    Some(match key {
        "age" => Provider::Age,
        "pgp" => Provider::OpenPgp,
        "kms" => Provider::AwsKms,
        "gcp_kms" => Provider::GcpKms,
        "azure_kv" => Provider::AzureKeyVault,
        "hc_vault" => Provider::HashicorpVault,
        _ => return None,
    })
}

fn selector_field(provider: Provider) -> &'static str {
    match provider {
        Provider::Age => "recipient",
        Provider::OpenPgp => "fp",
        Provider::AwsKms => "arn",
        Provider::GcpKms => "resource_id",
        Provider::AzureKeyVault => "vault_url",
        Provider::HashicorpVault => "vault_address",
    }
}

fn release_number(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            !part.is_empty() && part.len() <= 5 && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) && parts.next().is_none()
}

fn sealed_type(value: &str) -> Option<&str> {
    let mut fields = value.strip_prefix(WRAPPER)?.strip_suffix(']')?.split(',');
    let data = fields.next()?.strip_prefix("data:")?;
    let iv = fields.next()?.strip_prefix("iv:")?;
    let tag = fields.next()?.strip_prefix("tag:")?;
    let kind = fields.next()?.strip_prefix("type:")?;
    (fields.next().is_none()
        && (data.is_empty() || encoded(data))
        && encoded(iv)
        && encoded(tag)
        && matches!(kind, "str" | "bytes" | "int" | "float" | "bool" | "comment"))
    .then_some(kind)
}

fn encoded(value: &str) -> bool {
    let payload = value.trim_end_matches('=');
    !payload.is_empty()
        && value.len().is_multiple_of(4)
        && value.len() - payload.len() <= 2
        && payload
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
}
