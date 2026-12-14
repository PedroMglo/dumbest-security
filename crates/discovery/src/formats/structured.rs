//! Strict subsets. Never resolve a YAML alias, tag or merge key. A partial
//! match is discarded if any later part of the document fails validation.
use super::{field, Format, Hint, Labels};
use serde::de::DeserializeSeed;
use std::str::Chars;
use yaml_rust2::parser::{Event, Parser};

fn next(p: &mut Parser<Chars<'_>>) -> Option<Event> {
    p.next_token().ok().map(|(event, _)| event)
}

fn node(p: &mut Parser<Chars<'_>>, start: Event, depth: u8) -> Option<bool> {
    if depth > 16 {
        return None;
    }
    let mut hit = false;
    match start {
        Event::MappingStart(0, None) => {
            let mut keys = std::collections::BTreeSet::new();
            loop {
                let key = match next(p)? {
                    Event::MappingEnd => break,
                    Event::Scalar(k, _, 0, None) => k,
                    _ => return None,
                };
                if key.is_empty() || key.len() > 256 || key == "<<" || keys.len() >= 128 {
                    return None;
                }
                hit |= field(&key);
                if !keys.insert(key) {
                    return None;
                }
                let child = next(p)?;
                hit |= node(p, child, depth + 1)?;
            }
        }
        Event::SequenceStart(0, None) => {
            let mut count = 0;
            loop {
                let child = next(p)?;
                if child == Event::SequenceEnd {
                    break;
                }
                count += 1;
                if count > 256 {
                    return None;
                }
                hit |= node(p, child, depth + 1)?;
            }
        }
        Event::Scalar(_, _, 0, None) if depth > 0 => {}
        _ => return None,
    }
    Some(hit)
}

fn yaml(text: &str) -> Option<bool> {
    if text.lines().any(|l| l.trim_start().starts_with('%')) {
        return None;
    }
    let mut p = Parser::new_from_str(text);
    if next(&mut p)? != Event::StreamStart || next(&mut p)? != Event::DocumentStart {
        return None;
    }
    let root = next(&mut p)?;
    let hit = node(&mut p, root, 0)?;
    (next(&mut p)? == Event::DocumentEnd && next(&mut p)? == Event::StreamEnd).then_some(hit)
}

fn toml(text: &str) -> Option<bool> {
    // Bound the parse stage too. Highly dotted keys and heavily nested arrays
    // are intentionally outside this experiment, even inside quoted strings.
    if text.lines().any(|line| {
        line.bytes()
            .filter(|b| matches!(b, b'.' | b'[' | b'{'))
            .count()
            > 64
    }) {
        return None;
    }
    let de = toml::de::Deserializer::parse(text).ok()?;
    Labels(0).deserialize(de).ok()
}

fn ini(text: &str) -> Option<bool> {
    use std::collections::BTreeSet;
    let identifier = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b))
    };
    let mut sections = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut hit = false;
    let mut assignments = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if !identifier(section)
                || sections.len() >= 32
                || !sections.insert(section.to_ascii_lowercase())
            {
                return None;
            }
            keys.clear();
            continue;
        }
        let (key, value) = line.split_once(['=', ':'])?;
        let key = key.trim();
        if sections.is_empty()
            || !identifier(key)
            || assignments >= 128
            || value.trim_start().starts_with(['[', '{', '\'', '"'])
            || !keys.insert(key.to_ascii_lowercase())
        {
            return None;
        }
        assignments += 1;
        hit |= field(key);
    }
    (assignments > 0).then_some(hit)
}

fn result(format: Format, hit: Option<bool>) -> Hint {
    Hint {
        format: if hit.is_some() {
            format
        } else {
            Format::Malformed
        },
        potential_credential_field: hit.unwrap_or(false),
    }
}

/// Select by syntax, never a path. Preserve the existing strict JSON handling
/// for arrays and objects. Simple assignments remain deliberately ambiguous.
pub(super) fn detect(text: &str) -> Option<Hint> {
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
        if first.ends_with(']') && lines.any(|l| l.contains(['=', ':'])) {
            if let Some(hit) = toml(text) {
                return Some(result(Format::Toml, Some(hit)));
            }
            return Some(result(Format::Ini, ini(text)));
        }
        return None;
    }
    let assignment = first.split_once('=');
    let yaml_key = first.split_once(':').is_some_and(|(k, r)| {
        !k.contains('=') && (r.is_empty() || r.starts_with(char::is_whitespace))
    });
    if yaml_key || first == "---" || first.starts_with("- ") || first.starts_with('%') {
        return Some(result(Format::Yaml, yaml(text)));
    }
    if assignment
        .is_some_and(|(k, v)| k.contains('.') || v.trim_start().starts_with(['[', '{', '"', '\'']))
        || lines.any(|l| l.starts_with('[') && l.ends_with(']'))
    {
        return Some(result(Format::Toml, toml(text)));
    }
    None
}
