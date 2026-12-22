//! Credential shapes for static Compose declarations.
use crate::config_value;
use ds_domain::formats::CredentialValueKind;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod lineage;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use lineage::{
    project_compose_capture, project_compose_lineage, project_compose_with_builds,
    project_compose_with_mounts, project_compose_with_options, project_recorded_compose_capture,
    ComposeBuildCapture, ComposeOptions,
};

pub(super) fn resource_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

pub(super) fn assignment(value: &str) -> Option<CredentialValueKind> {
    let (key, value) = value
        .split_once('=')
        .map_or((value, None), |(key, value)| (key, Some(value)));
    (config_value::is_name(key) && super::field(key))
        .then(|| value.map_or(CredentialValueKind::Reference, variable))
}

pub(super) fn variable(mut value: &str) -> CredentialValueKind {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    if value.is_empty() {
        return Empty;
    }
    if config_value::reference(value).is_some()
        || value.strip_prefix('$').is_some_and(config_value::is_name)
    {
        return Reference;
    }
    while let Some((_, tail)) = value.split_once('$') {
        let Some(rest) = tail.strip_prefix('$') else {
            return Unclassified;
        };
        value = rest;
    }
    Literal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{detect, Format};

    #[test]
    fn classifies_compose_environment_and_build_assignments_in_context() {
        use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
        for (fields, wanted) in [
            ("environment: {APP_TOKEN: null}", Reference),
            ("environment: {APP_TOKEN: ''}", Empty),
            ("environment: {APP_TOKEN: ' '}", Literal),
            ("environment: {APP_TOKEN: '$LOOKUP_TOKEN'}", Reference),
            ("environment: {APP_TOKEN: '${LOOKUP_TOKEN}'}", Reference),
            (
                "environment: {APP_TOKEN: '${LOOKUP_TOKEN:-fixture}'}",
                Unclassified,
            ),
            ("environment: {APP_TOKEN: '$$LOOKUP_TOKEN'}", Literal),
            ("environment: [APP_TOKEN]", Reference),
            ("environment: [APP_TOKEN=]", Empty),
            ("environment: [APP_TOKEN=literal-canary]", Literal),
            ("environment: {APP_TOKEN: true}", Unclassified),
            ("build: {args: [APP_TOKEN]}", Reference),
            ("build: {args: {APP_TOKEN: 'literal-canary'}}", Literal),
            ("secrets: [synthetic-key]", Reference),
            (
                "secrets: [{source: synthetic-key, target: /fixture/canary}]",
                Reference,
            ),
            ("build: {context: ., secrets: [synthetic-key]}", Reference),
        ] {
            let body = format!("services:\n  app:\n    image: example.invalid/lab\n    {fields}\n");
            let hint = detect(body.as_bytes());
            assert_eq!(hint.format, Format::ComposeManifest, "{fields}");
            assert_eq!(hint.credential_value_kinds, wanted.into(), "{fields}");
        }
        let body =
            br#"{"services":{"worker":{"build":{"context":".","args":{"APP_TOKEN":null}}}}}"#;
        let hint = detect(body);
        assert_eq!(hint.format, Format::ComposeManifest);
        assert_eq!(hint.credential_value_kinds, Reference.into());
        let ordinary =
            detect(b"services:\n  app:\n    image: test\n    labels: {APP_TOKEN: fixture}\n");
        assert_eq!(ordinary.credential_value_kinds, Literal.into());
    }

    #[test]
    fn requires_a_workload_anchor_and_preserves_strict_document_limits() {
        let generic = b"services:\n  app:\n    endpoint: http://example.invalid\n    environment: [APP_TOKEN]\n";
        assert_eq!(detect(generic).format, Format::Yaml);
        assert!(detect(generic).credential_value_kinds.is_empty());
        let extension =
            b"x-template:\n  services:\n    app: {image: test, environment: [APP_TOKEN]}\n";
        assert_eq!(detect(extension).format, Format::Yaml);
        for malformed in [
            &b"services:\n  app: {image: test, image: repeat, environment: [APP_TOKEN]}\n"[..],
            b"services:\n  app: {image: test, environment: &env [APP_TOKEN]}\n",
            b"services:\n  app: {image: test, environment: [APP_TOKEN]}\n---\nfoo: bar\n",
            br#"{"services":{"app":{"image":"test","environment":{"APP_TOKEN":"a","APP_TOKEN":"b"}}}}"#,
        ] {
            let hint = detect(malformed);
            assert_eq!(hint.format, Format::Malformed);
            assert!(hint.credential_value_kinds.is_empty());
        }
        let body = format!(
            "services:\n  app:\n    image: test\n    environment:\n{}",
            "      - APP_TOKEN\n".repeat(257)
        );
        let limited = detect(body.as_bytes());
        assert_eq!(limited.format, Format::DocumentLimit);
        assert!(limited.credential_value_kinds.is_empty());
    }
}
