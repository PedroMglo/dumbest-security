use super::{Secret, Value};
use crate::formats::{decode_credential_bytes, registry_secret_fields, MAX_INPUT};
use data_encoding::BASE64;
use ds_domain::kubernetes::{Id, RegistryCredential, RegistryEvidence, RegistrySecretKind};

pub(super) fn credentials(secrets: &[Secret<'_>]) -> Option<Vec<RegistryCredential>> {
    let mut credentials = Vec::new();
    for (index, secret) in secrets.iter().enumerate() {
        let Some((kind, evidence)) = field(secret.object) else {
            continue;
        };
        credentials.push(RegistryCredential {
            secret: Id::new((index + 1).try_into().ok()?)?,
            kind,
            evidence,
        });
    }
    Some(credentials)
}

fn field(secret: &Value) -> Option<(RegistrySecretKind, RegistryEvidence)> {
    let (kind, key) = match secret.get("type")?.text()? {
        "kubernetes.io/dockerconfigjson" => {
            (RegistrySecretKind::DockerConfigJson, ".dockerconfigjson")
        }
        "kubernetes.io/dockercfg" => (RegistrySecretKind::DockerCfg, ".dockercfg"),
        _ => return None,
    };
    let value = |section| secret.get(section)?.get(key)?.text();
    let report = if let Some(text) = value("stringData") {
        registry_secret_fields(text.as_bytes(), kind)
    } else if let Some(encoded) = value("data") {
        if encoded.len() > MAX_INPUT.div_ceil(3) * 4 {
            return Some((kind, RegistryEvidence::Unavailable {}));
        }
        decode_credential_bytes(&BASE64, encoded)
            .and_then(|bytes| registry_secret_fields(&bytes, kind))
    } else {
        return Some((kind, RegistryEvidence::Missing {}));
    };
    let evidence = report.map_or(
        RegistryEvidence::Unavailable {},
        |(entries, credential_value_kinds)| RegistryEvidence::Observed {
            entries,
            credential_value_kinds,
        },
    );
    Some((kind, evidence))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest_document;
    use serde_json::json;

    #[test]
    fn respects_payload_size_and_string_data_precedence() {
        let valid = r#"{"auths":{"fixture.invalid":{"password":"synthetic"}}}"#;
        let oversized = format!("{valid}{}", " ".repeat(MAX_INPUT - valid.len() + 1));
        let accepted = BASE64.encode(valid.as_bytes());
        let too_large = BASE64.encode(oversized.as_bytes());
        let inspect = |data, string_data| {
            let input = json!({
                "type":"kubernetes.io/dockerconfigjson",
                "data":data,
                "stringData":string_data
            })
            .to_string();
            let objects = manifest_document::decode(&input).unwrap();
            field(&objects[0]).unwrap().1
        };
        assert!(matches!(
            inspect(json!({".dockerconfigjson":&accepted}), json!({})),
            RegistryEvidence::Observed { entries: 1, .. }
        ));
        assert_eq!(
            inspect(
                json!({".dockerconfigjson":&accepted}),
                json!({".dockerconfigjson":oversized})
            ),
            RegistryEvidence::Unavailable {}
        );
        assert_eq!(
            inspect(json!({".dockerconfigjson":too_large}), json!({})),
            RegistryEvidence::Unavailable {}
        );
    }
}
