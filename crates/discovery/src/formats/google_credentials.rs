//! Shape observations for two Google Application Default Credentials JSON types.
use super::{CredentialValueKind, CredentialValueKinds};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    AuthorizedUser,
    ServiceAccount,
}

#[derive(Deserialize)]
struct Config {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default, deserialize_with = "nonblank")]
    client_id: bool,
    #[serde(default, deserialize_with = "nonblank")]
    client_email: bool,
    #[serde(default, deserialize_with = "nonblank")]
    token_uri: bool,
    #[serde(default, deserialize_with = "credential")]
    client_secret: Option<CredentialValueKinds>,
    #[serde(default, deserialize_with = "credential")]
    refresh_token: Option<CredentialValueKinds>,
    #[serde(default, deserialize_with = "credential")]
    token: Option<CredentialValueKinds>,
    #[serde(default, deserialize_with = "credential")]
    rapt_token: Option<CredentialValueKinds>,
    #[serde(default, deserialize_with = "credential")]
    private_key: Option<CredentialValueKinds>,
}

/// The generic JSON pass has already checked framing, duplicate keys and budgets.
pub(super) fn detect_validated_json(text: &str) -> Option<CredentialValueKinds> {
    let config: Config = serde_json::from_str(text).ok()?;
    match config.kind {
        Kind::AuthorizedUser if config.client_id && config.private_key.is_none() => {
            let mut kinds = config.client_secret?;
            kinds |= config.refresh_token?;
            kinds |= config.token.unwrap_or_default();
            kinds |= config.rapt_token.unwrap_or_default();
            Some(kinds)
        }
        Kind::ServiceAccount
            if config.client_email
                && config.token_uri
                && config.client_secret.is_none()
                && config.refresh_token.is_none() =>
        {
            config.private_key
        }
        _ => None,
    }
}

fn nonblank<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    let value = Option::<String>::deserialize(d)?.map(Zeroizing::new);
    Ok(value.is_some_and(|text| {
        !text.is_empty() && !text.chars().any(|c| c.is_whitespace() || c.is_control())
    }))
}

fn credential<'de, D: Deserializer<'de>>(d: D) -> Result<Option<CredentialValueKinds>, D::Error> {
    let value = Option::<String>::deserialize(d)?.map(Zeroizing::new);
    Ok(value.map(|text| {
        let kind = if text.is_empty() {
            CredentialValueKind::Empty
        } else {
            CredentialValueKind::Literal
        };
        kind.into()
    }))
}
