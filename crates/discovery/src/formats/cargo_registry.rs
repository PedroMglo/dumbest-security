//! Recognize the token tables written to a Cargo credential file.
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_cargo_registry_lineage, project_recorded_cargo_registry_lineage};

fn registry_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[derive(Clone, Copy)]
pub(super) enum Position {
    Root,
    Registry,
    Registries,
    Token,
    Other,
}

impl Position {
    pub(super) fn map_value(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "registry") => Self::Registry,
            (Self::Root, "registries") => Self::Registries,
            (Self::Registries, name) if registry_name(name) => Self::Registry,
            (Self::Registry, "token") => Self::Token,
            _ => Self::Other,
        }
    }

    pub(super) fn mapping(self) -> Findings {
        if matches!(self, Self::Root | Self::Registry | Self::Registries) {
            Findings::default()
        } else {
            Findings::unexpected()
        }
    }

    pub(super) fn text(self, value: &str) -> Findings {
        if !matches!(self, Self::Token) {
            return Findings::unexpected();
        }
        let kind = if value.is_empty() {
            CredentialValueKind::Empty
        } else {
            CredentialValueKind::Literal
        };
        Findings {
            tokens: kind.into(),
            unexpected: false,
        }
    }
}

#[derive(Default)]
pub(super) struct Findings {
    tokens: CredentialValueKinds,
    unexpected: bool,
}

impl Findings {
    pub(super) fn unexpected() -> Self {
        Self {
            unexpected: true,
            ..Self::default()
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.unexpected |= other.unexpected;
        self.tokens |= other.tokens;
    }

    pub(super) fn recognized(&self) -> Option<CredentialValueKinds> {
        (!self.unexpected && !self.tokens.is_empty()).then_some(self.tokens)
    }
}
