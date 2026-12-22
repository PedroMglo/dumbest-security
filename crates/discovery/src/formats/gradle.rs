//! Recognize Gradle property declarations and project only credential shapes.
use super::{field, java_properties, java_tls, Format, Hint};
use crate::config_value;
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{project_gradle_lineage, project_recorded_gradle_lineage};

pub(super) fn detect(text: &str) -> Option<Hint> {
    inspect(text, |_, _| {})
}

fn inspect(text: &str, mut property: impl FnMut(&str, &str)) -> Option<Hint> {
    if ![
        "org.gradle.",
        "systemProp.",
        "signing.",
        "signingInMemory",
        "\\",
    ]
    .iter()
    .any(|seed| text.contains(seed))
    {
        return None;
    }

    let mut recognized = false;
    let mut kinds = CredentialValueKinds::default();
    java_properties::visit(text, |key, value, _has_equals| {
        recognized |= marker(key);
        property(key, value);
        let observed = if key == "org.gradle.jvmargs" {
            jvm_kinds(value).unwrap_or_default()
        } else {
            property_kind(key, value)
                .map(Into::into)
                .unwrap_or_default()
        };
        kinds |= observed;
        Some(())
    })?;
    recognized.then(|| Hint::new(Format::GradleProperties, kinds))
}

fn marker(key: &str) -> bool {
    ["org.gradle.", "systemProp."].into_iter().any(|prefix| {
        key.strip_prefix(prefix).is_some_and(|suffix| {
            suffix.split('.').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        })
    }) || matches!(
        key,
        "signing.keyId"
            | "signing.password"
            | "signing.secretKeyRingFile"
            | "signingInMemoryKey"
            | "signingInMemoryKeyId"
            | "signingInMemoryKeyPassword"
    )
}

fn property_kind(name: &str, value: &str) -> Option<CredentialValueKind> {
    use CredentialValueKind::{Literal, Reference};

    let name = name.strip_prefix("org.gradle.project.").unwrap_or(name);
    let name = name.strip_prefix("systemProp.").unwrap_or(name);
    if matches!(
        name,
        "javax.net.ssl.keyStore" | "javax.net.ssl.trustStore" | "signing.secretKeyRingFile"
    ) {
        if name.starts_with("javax.net.ssl.") && value.trim() == "NONE" {
            return None;
        }
        return Some(match config_value::text(value) {
            Literal => Reference,
            kind => kind,
        });
    }
    let tail = name.rsplit('.').next()?;
    let camel_credential = tail.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && [
            "Password",
            "Passphrase",
            "Token",
            "Secret",
            "ApiKey",
            "PrivateKey",
            "SecretAccessKey",
        ]
        .into_iter()
        .any(|suffix| {
            tail.strip_suffix(suffix)
                .is_some_and(|prefix| !prefix.is_empty())
        });
    (field(name) || camel_credential || name == "signingInMemoryKey")
        .then(|| config_value::text(value))
}

fn jvm_kinds(mut value: &str) -> Option<CredentialValueKinds> {
    let mut kinds = CredentialValueKinds::default();
    while let Some(argument) = java_tls::argument(&mut value)? {
        if !argument.head.starts_with('-') {
            return None;
        }
        if let Some(property) = argument.head.strip_prefix("-D") {
            let (name, actual) = property.split_once('=').unwrap_or((property, ""));
            if let Some(kind) = property_kind(name, argument.quoted_value.unwrap_or(actual)) {
                kinds |= kind.into();
            }
        }
    }
    Some(kinds)
}
