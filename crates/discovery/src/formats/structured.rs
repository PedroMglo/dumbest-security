//! Strict subsets. The isolated Vault recognizer inspects one inert scalar
//! tag. Aliases, merge keys and other tags are refused.
use super::{
    ansible_vault, credential_patterns, deserialize_document, field, DocumentError, Findings,
    Format, Hint, Labels, MAX_ARRAY_ENTRIES, MAX_DOCUMENT_DEPTH, MAX_KEY_BYTES, MAX_MAP_ENTRIES,
};
use crate::config_value;
use ds_domain::formats::{CredentialPatterns, CredentialValueKind, CredentialValueKinds};
use std::{collections::BTreeSet, str::Chars};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::{scanner::TScalarStyle, Yaml};
use zeroize::Zeroizing;

fn next(p: &mut Parser<Chars<'_>>) -> Result<Event, DocumentError> {
    p.next_token()
        .map(|(event, _)| event)
        .map_err(|_| DocumentError::Invalid)
}

fn node(
    p: &mut Parser<Chars<'_>>,
    start: Event,
    labels: Labels,
    vault: &mut Option<VaultScalars<'_>>,
    authorization: bool,
) -> Result<Findings, DocumentError> {
    if labels.depth > MAX_DOCUMENT_DEPTH {
        return Err(DocumentError::Limit);
    }
    match start {
        Event::MappingStart(0, None) => {
            let mut findings = labels.mapping();
            let mut keys = std::collections::BTreeSet::new();
            loop {
                let key = match next(p)? {
                    Event::MappingEnd => break,
                    Event::Scalar(k, _, 0, None) => k,
                    _ => return Err(DocumentError::Invalid),
                };
                if key.is_empty() || key == "<<" {
                    return Err(DocumentError::Invalid);
                }
                if key.len() > MAX_KEY_BYTES || keys.len() >= MAX_MAP_ENTRIES {
                    return Err(DocumentError::Limit);
                }
                let labels = labels.map_value(&key);
                let authorization = key.eq_ignore_ascii_case("authorization");
                if !keys.insert(key) {
                    return Err(DocumentError::Invalid);
                }
                let child = next(p)?;
                findings.merge(node(p, child, labels, vault, authorization)?);
            }
            Ok(labels.finish_mapping(findings))
        }
        Event::SequenceStart(0, None) => {
            let mut findings = labels.sequence();
            let mut count = 0;
            loop {
                let child = next(p)?;
                if child == Event::SequenceEnd {
                    break;
                }
                count += 1;
                if count > MAX_ARRAY_ENTRIES {
                    return Err(DocumentError::Limit);
                }
                findings.merge(node(p, child, labels.sequence_value(), vault, false)?);
            }
            Ok(findings)
        }
        Event::Scalar(value, style, 0, None) if labels.depth > 0 => {
            if let Some(vault) = vault {
                vault.observe_cleartext(&value, authorization);
            }
            Ok(yaml_scalar(labels, &value, style))
        }
        Event::Scalar(value, TScalarStyle::Literal, 0, Some(tag))
            if labels.depth > 0 && tag.handle == "!" && tag.suffix == "vault" =>
        {
            let vault = vault.as_mut().ok_or(DocumentError::Invalid)?;
            let value = Zeroizing::new(value);
            let label =
                ansible_vault::envelope(value.as_bytes(), false).ok_or(DocumentError::Invalid)?;
            vault
                .matches
                .extend(ansible_vault::matching_declarations(vault.ids, label));
            vault.present = true;
            Ok(Findings::default())
        }
        _ => Err(DocumentError::Invalid),
    }
}

fn yaml_scalar(labels: Labels, value: &str, style: TScalarStyle) -> Findings {
    if !labels.observe_scalar() {
        return Findings::default();
    }
    if style != TScalarStyle::Plain {
        return labels.text(value, || config_value::text(value));
    }
    match Yaml::from_str(value) {
        Yaml::Null => labels.null(),
        Yaml::String(_) if matches!(value, "Null" | "NULL") => labels.null(),
        Yaml::String(_) => labels.text(value, || config_value::text(value)),
        _ => labels.hint(CredentialValueKind::Unclassified),
    }
}

#[derive(Default)]
struct VaultScalars<'a> {
    ids: &'a [Option<&'a str>],
    matches: BTreeSet<usize>,
    present: bool,
    cleartext_patterns: CredentialPatterns,
}

impl VaultScalars<'_> {
    fn observe_cleartext(&mut self, value: &str, authorization: bool) {
        for pattern in credential_patterns::detect(value).iter() {
            self.cleartext_patterns.insert(pattern);
        }
        if let Some(pattern) = authorization
            .then(|| credential_patterns::authorization_value(value))
            .flatten()
        {
            self.cleartext_patterns.insert(pattern);
        }
    }
}

pub(super) fn detect_ansible_vault(
    text: &str,
    ids: &[Option<&str>],
) -> Option<(Hint, BTreeSet<usize>)> {
    if !text.contains("!vault") {
        return None;
    }
    let mut vault = Some(VaultScalars {
        ids,
        ..VaultScalars::default()
    });
    let findings = yaml(text, &mut vault).ok()?;
    let vault = vault?;
    if !vault.present || findings.sops.hint().is_some() {
        return None;
    }
    let mut hint = Hint::new(Format::AnsibleVaultYaml, findings.named);
    hint.credential_patterns = vault.cleartext_patterns;
    Some((hint, vault.matches))
}

fn yaml(text: &str, vault: &mut Option<VaultScalars<'_>>) -> Result<Findings, DocumentError> {
    if text.lines().any(|l| l.trim_start().starts_with('%')) {
        return Err(DocumentError::Invalid);
    }
    let mut p = Parser::new_from_str(text);
    if next(&mut p)? != Event::StreamStart || next(&mut p)? != Event::DocumentStart {
        return Err(DocumentError::Invalid);
    }
    let root = next(&mut p)?;
    let findings = node(&mut p, root, Labels::manifest(text), vault, false)?;
    (next(&mut p)? == Event::DocumentEnd && next(&mut p)? == Event::StreamEnd)
        .then_some(findings)
        .ok_or(DocumentError::Invalid)
}

fn toml(text: &str, labels: Labels) -> Result<Hint, DocumentError> {
    // Bound the parse stage too. Highly dotted keys and heavily nested arrays
    // are intentionally outside this experiment, even inside quoted strings.
    if text.lines().any(|line| {
        line.bytes()
            .filter(|b| matches!(b, b'.' | b'[' | b'{'))
            .count()
            > 64
    }) {
        return Err(DocumentError::Limit);
    }
    let de = toml::de::Deserializer::parse(text).map_err(|_| DocumentError::Invalid)?;
    let findings = deserialize_document(labels, de)?;
    Ok(findings.cargo_registry.recognized().map_or_else(
        || Hint::new(Format::Toml, findings.kinds()),
        |tokens| Hint::new(Format::CargoRegistryCredentials, tokens),
    ))
}

fn ini(text: &str) -> Result<CredentialValueKinds, DocumentError> {
    use std::collections::BTreeSet;
    let identifier = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b))
    };
    let mut sections = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut kinds = CredentialValueKinds::default();
    let mut assignments = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if !identifier(section) {
                return Err(DocumentError::Invalid);
            }
            if section.len() > 128 || sections.len() >= 32 {
                return Err(DocumentError::Limit);
            }
            if !sections.insert(section.to_ascii_lowercase()) {
                return Err(DocumentError::Invalid);
            }
            keys.clear();
            continue;
        }
        let (key, value) = line.split_once(['=', ':']).ok_or(DocumentError::Invalid)?;
        let key = key.trim();
        if sections.is_empty()
            || !identifier(key)
            || value.trim_start().starts_with(['[', '{', '\'', '"'])
        {
            return Err(DocumentError::Invalid);
        }
        if key.len() > 128 || assignments >= 128 {
            return Err(DocumentError::Limit);
        }
        if !keys.insert(key.to_ascii_lowercase()) {
            return Err(DocumentError::Invalid);
        }
        assignments += 1;
        if field(key) {
            kinds |= config_value::assignment(value).into();
        }
    }
    (assignments > 0)
        .then_some(kinds)
        .ok_or(DocumentError::Invalid)
}

/// Select by syntax. The caller has already checked bracket-prefixed input
/// for a complete JSON document. Simple assignments remain ambiguous.
pub(super) fn detect(text: &str, toml_labels: Labels) -> Option<Hint> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']));
    let first = lines.next()?;
    if first.starts_with("export ") {
        return None;
    }
    if first.starts_with('{') {
        return None;
    }
    if first.starts_with('[') {
        if lines.any(|l| l.contains(['=', ':'])) {
            return Some(match toml(text, toml_labels) {
                Ok(hint) => hint,
                Err(toml_error) => {
                    // A valid INI document can contain syntax outside the TOML
                    // budget. Keep its evidence if it satisfies the INI rules.
                    let result = ini(text).map_err(|ini_error| match toml_error {
                        DocumentError::Limit => DocumentError::Limit,
                        DocumentError::Invalid => ini_error,
                    });
                    Hint::document(Format::Ini, result)
                }
            });
        }
        return None;
    }
    let assignment = first.split_once('=');
    let yaml_key = first.split_once(':').is_some_and(|(k, r)| {
        !k.contains('=') && (r.is_empty() || r.starts_with(char::is_whitespace))
    });
    if yaml_key || first == "---" || first.starts_with("- ") || first.starts_with('%') {
        return Some(match yaml(text, &mut None) {
            Ok(findings) => {
                if let Some(hint) = findings.sops.hint() {
                    hint
                } else if findings.kubeconfig.recognizes(findings.v1) {
                    Hint::new(Format::Kubeconfig, findings.kubeconfig.fields)
                } else if findings.compose {
                    Hint::new(Format::ComposeManifest, findings.kinds())
                } else {
                    Hint::new(Format::Yaml, findings.kinds())
                }
            }
            Err(error) => Hint::document(Format::Yaml, Err(error)),
        });
    }
    if assignment
        .is_some_and(|(k, v)| k.contains('.') || v.trim_start().starts_with(['[', '{', '"', '\'']))
        || lines.any(|l| l.starts_with('[') && l.ends_with(']'))
    {
        return Some(
            toml(text, toml_labels)
                .unwrap_or_else(|error| Hint::document(Format::Toml, Err(error))),
        );
    }
    None
}
