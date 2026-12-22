//! Static Dockerfile observations. Shell commands and build inputs remain inert.
use super::{field, DocumentError, Format, Hint};
use crate::config_value;
use ds_domain::formats::{CredentialValueKind, CredentialValueKinds};
use std::collections::{BTreeSet, VecDeque};
use zeroize::Zeroizing;

const MAX_INSTRUCTIONS: usize = 128;
const MAX_STAGES: usize = 32;
const MAX_ARGUMENTS: usize = 128;
const MAX_HEREDOCS: usize = 8;

pub(super) fn detect(text: &str) -> Option<Hint> {
    let first = text
        .lines()
        .map(str::trim_ascii_start)
        .find(|line| !line.trim_ascii().is_empty() && !line.starts_with('#'))?;
    let (name, _) = instruction(first);
    if ["FROM", "ARG"]
        .iter()
        .all(|keyword| !name.eq_ignore_ascii_case(keyword))
    {
        return None;
    }

    let mut stages = 0;
    let result = declarations(text, &mut stages, &mut |_| Ok(()));
    (stages > 0).then(|| Hint::document(Format::Dockerfile, result))
}

fn instruction(line: &str) -> (&str, &str) {
    line.split_once(|c: char| c.is_ascii_whitespace())
        .map_or((line, ""), |(name, rest)| (name, rest.trim_ascii_start()))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) fn secret_mount_ids(text: &str, limit: usize) -> Option<Vec<Option<Zeroizing<String>>>> {
    let mut mounts = Vec::new();
    let mut stages = 0;
    declarations(text, &mut stages, &mut |id| {
        if mounts.len() == limit {
            return Err(DocumentError::Limit);
        }
        mounts.push(id.map(|id| Zeroizing::new(id.to_owned())));
        Ok(())
    })
    .ok()?;
    (stages != 0).then_some(mounts)
}

fn declarations(
    text: &str,
    stages: &mut usize,
    secret_mount: &mut impl FnMut(Option<&str>) -> Result<(), DocumentError>,
) -> Result<CredentialValueKinds, DocumentError> {
    let mut escape = '\\';
    let mut escape_set = false;
    let mut directives = true;
    let mut logical = Zeroizing::new(String::with_capacity(text.len()));
    let mut continued = false;
    let mut count = 0;
    let mut kinds = CredentialValueKinds::default();
    let mut heredocs = VecDeque::<Heredoc>::new();
    for physical in text.lines() {
        if let Some(document) = heredocs.front() {
            let line = if document.strip_tabs {
                physical.trim_start_matches('\t')
            } else {
                physical
            };
            if line == document.end.as_str() {
                heredocs.pop_front();
            }
            continue;
        }
        let line = physical.trim_ascii_start();
        if line.starts_with('#') {
            if directives && directive(line, &mut escape, &mut escape_set)? {
                continue;
            }
            directives = false;
            continue;
        }
        directives = false;
        if line.is_empty() {
            continue;
        }
        let line = if continued { physical } else { line };
        let end = line.trim_end_matches([' ', '\t']);
        let trailing_escapes = end.chars().rev().take_while(|&c| c == escape).count();
        continued = trailing_escapes % 2 == 1;
        if continued {
            logical.push_str(&end[..end.len() - escape.len_utf8()]);
            continue;
        }
        logical.push_str(line);
        count += 1;
        if count > MAX_INSTRUCTIONS {
            return Err(DocumentError::Limit);
        }
        let (name, arguments) = instruction(logical.trim_ascii_start());
        if name.eq_ignore_ascii_case("FROM") {
            stage(arguments)?;
            *stages += 1;
            if *stages > MAX_STAGES {
                return Err(DocumentError::Limit);
            }
        } else if name.eq_ignore_ascii_case("ARG") {
            kinds |= variables(arguments, escape, false)?;
        } else if *stages == 0 {
            return Err(DocumentError::Invalid);
        } else if name.eq_ignore_ascii_case("ENV") {
            kinds |= variables(arguments, escape, true)?;
        } else {
            kinds |= build_instruction(name, arguments, escape, &mut heredocs, secret_mount)?;
        }
        logical.clear();
    }
    if continued || !heredocs.is_empty() {
        return Err(DocumentError::Invalid);
    }
    Ok(kinds)
}

fn directive(line: &str, escape: &mut char, seen: &mut bool) -> Result<bool, DocumentError> {
    let Some((name, value)) = line[1..].split_once('=') else {
        return Ok(false);
    };
    let name = name.trim_ascii();
    if !name.eq_ignore_ascii_case("escape") {
        return Ok(name.eq_ignore_ascii_case("syntax") || name.eq_ignore_ascii_case("check"));
    }
    if *seen {
        return Err(DocumentError::Invalid);
    }
    *escape = match value.trim_ascii() {
        "\\" => '\\',
        "\x60" => '\x60',
        _ => return Err(DocumentError::Invalid),
    };
    *seen = true;
    Ok(true)
}

fn stage(arguments: &str) -> Result<(), DocumentError> {
    let mut words = arguments.split_ascii_whitespace();
    let first = words.next().ok_or(DocumentError::Invalid)?;
    let image = if let Some(platform) = first.strip_prefix("--platform=") {
        if platform.is_empty() {
            return Err(DocumentError::Invalid);
        }
        words.next().ok_or(DocumentError::Invalid)?
    } else {
        first
    };
    let valid_image = image
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'$' | b'['))
        && image
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-@[]{}+=?$".contains(&byte));
    if !valid_image {
        return Err(DocumentError::Invalid);
    }
    if let Some(alias) = words.next() {
        if !alias.eq_ignore_ascii_case("AS")
            || !words.next().is_some_and(|name| {
                name.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            })
            || words.next().is_some()
        {
            return Err(DocumentError::Invalid);
        }
    }
    Ok(())
}

fn variables(
    mut arguments: &str,
    escape: char,
    environment: bool,
) -> Result<CredentialValueKinds, DocumentError> {
    let mut kinds = CredentialValueKinds::default();
    for position in 0..MAX_ARGUMENTS {
        if arguments.is_empty() {
            return (position > 0)
                .then_some(kinds)
                .ok_or(DocumentError::Invalid);
        }
        let word = take_word(&mut arguments, escape)?;
        if let Some((name, value)) = word.split_once('=') {
            kinds |= assignment(name, Some(value), escape)?;
        } else if !environment {
            kinds |= assignment(word, None, escape)?;
        } else if position == 0 && !arguments.is_empty() {
            return assignment(word, Some(arguments.trim_ascii_end()), escape);
        } else {
            return Err(DocumentError::Invalid);
        }
    }
    arguments
        .is_empty()
        .then_some(kinds)
        .ok_or(DocumentError::Limit)
}

fn assignment(
    name: &str,
    value: Option<&str>,
    escape: char,
) -> Result<CredentialValueKinds, DocumentError> {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    if !config_value::is_name(name) {
        return Err(DocumentError::Invalid);
    }
    let Some(value) = value else {
        return Ok(if field(name) {
            Reference.into()
        } else {
            CredentialValueKinds::default()
        });
    };
    let word = scan(value, escape, Delimiter::End)?;
    if !field(name) {
        return Ok(CredentialValueKinds::default());
    }
    let reference = unquote(value, '"');
    let kind = if !word.content {
        Empty
    } else if !word.expansion {
        Literal
    } else if config_value::reference(reference).is_some()
        || reference
            .strip_prefix('$')
            .is_some_and(config_value::is_name)
    {
        Reference
    } else {
        Unclassified
    };
    Ok(kind.into())
}

enum Delimiter {
    Space,
    Comma,
    End,
}

#[derive(Default)]
struct Word {
    end: usize,
    content: bool,
    expansion: bool,
}

fn scan(input: &str, escape: char, delimiter: Delimiter) -> Result<Word, DocumentError> {
    let mut word = Word {
        end: input.len(),
        ..Word::default()
    };
    let mut quote = None;
    let mut chars = input.char_indices();
    while let Some((index, c)) = chars.next() {
        if Some(c) == quote {
            quote = None;
        } else if quote == Some('\'') {
            word.content = true;
        } else if c == escape {
            chars.next().ok_or(DocumentError::Invalid)?;
            word.content = true;
        } else if matches!(c, '\'' | '"') && quote.is_none() {
            quote = Some(c);
        } else if quote.is_none()
            && match delimiter {
                Delimiter::Space => c.is_ascii_whitespace(),
                Delimiter::Comma => c == ',',
                Delimiter::End => false,
            }
        {
            word.end = index;
            break;
        } else {
            word.content = true;
            word.expansion |= c == '$';
        }
    }
    quote
        .is_none()
        .then_some(word)
        .ok_or(DocumentError::Invalid)
}

fn take_word<'a>(input: &mut &'a str, escape: char) -> Result<&'a str, DocumentError> {
    let end = scan(input, escape, Delimiter::Space)?.end;
    let (word, rest) = input.split_at(end);
    *input = rest.trim_ascii_start();
    Ok(word)
}

fn unquote(input: &str, quote: char) -> &str {
    input
        .strip_prefix(quote)
        .and_then(|value| value.strip_suffix(quote))
        .unwrap_or(input)
}

fn may_use_heredoc(name: &str) -> bool {
    ["RUN", "ADD", "COPY"]
        .iter()
        .any(|keyword| name.eq_ignore_ascii_case(keyword))
}

fn build_instruction(
    name: &str,
    mut arguments: &str,
    escape: char,
    heredocs: &mut VecDeque<Heredoc>,
    secret_mount: &mut impl FnMut(Option<&str>) -> Result<(), DocumentError>,
) -> Result<CredentialValueKinds, DocumentError> {
    const OTHER: &[&str] = &[
        "CMD",
        "ENTRYPOINT",
        "EXPOSE",
        "HEALTHCHECK",
        "LABEL",
        "MAINTAINER",
        "ONBUILD",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    ];
    let run = name.eq_ignore_ascii_case("RUN");
    let accepts_heredoc = may_use_heredoc(name);
    if arguments.is_empty()
        || (!accepts_heredoc
            && OTHER
                .iter()
                .all(|keyword| !name.eq_ignore_ascii_case(keyword)))
    {
        return Err(DocumentError::Invalid);
    }
    let mut kinds = CredentialValueKinds::default();
    if run {
        while arguments.starts_with("--") {
            let flag = take_word(&mut arguments, escape)?;
            if flag == "--" {
                break;
            }
            if let Some(options) = flag.strip_prefix("--mount=") {
                match mount(options, escape)? {
                    Mount::Secret(id) => {
                        secret_mount(id)?;
                        kinds |= CredentialValueKind::Reference.into();
                    }
                    Mount::Ssh => kinds |= CredentialValueKind::Reference.into(),
                    Mount::Other => {}
                }
            }
        }
        if arguments.is_empty() {
            return Err(DocumentError::Invalid);
        }
    }
    let (heredoc_instruction, arguments) = if name.eq_ignore_ascii_case("ONBUILD") {
        instruction(arguments)
    } else {
        (name, arguments)
    };
    if may_use_heredoc(heredoc_instruction)
        && !arguments.starts_with('[')
        && arguments.contains("<<")
    {
        record_heredocs(arguments, escape, heredocs)?;
    }
    Ok(kinds)
}

enum Mount<'a> {
    Secret(Option<&'a str>),
    Ssh,
    Other,
}

fn mount(mut options: &str, escape: char) -> Result<Mount<'_>, DocumentError> {
    if options.is_empty() {
        return Err(DocumentError::Invalid);
    }
    let mut fields = BTreeSet::new();
    let mut kind = "";
    let mut id = None;
    let mut target = None;
    let mut repeated_target = false;
    for _ in 0..MAX_ARGUMENTS {
        let end = scan(options, escape, Delimiter::Comma)?.end;
        let field = &options[..end];
        let (key, value) = field.split_once('=').unwrap_or((field, ""));
        if key.is_empty() || !fields.insert(key) {
            return Err(DocumentError::Invalid);
        }
        let value = match value.chars().next() {
            Some(quote @ ('\'' | '"')) => unquote(value, quote),
            _ => value,
        };
        match key {
            "type" => kind = value,
            "id" => id = Some(value),
            "target" | "dst" | "destination" => repeated_target |= target.replace(value).is_some(),
            _ => {}
        }
        if end == options.len() {
            return Ok(match kind {
                "secret" => Mount::Secret(
                    id.or_else(|| {
                        target
                            .filter(|_| !repeated_target)
                            .and_then(default_mount_id)
                    })
                    .filter(|id| super::compose::resource_name(id)),
                ),
                "ssh" => Mount::Ssh,
                _ => Mount::Other,
            });
        }
        options = &options[end + 1..];
    }
    Err(DocumentError::Limit)
}

fn default_mount_id(target: &str) -> Option<&str> {
    let path = target.strip_prefix('/')?;
    if path
        .split('/')
        .any(|part| part == "." || part == ".." || !super::compose::resource_name(part))
    {
        return None;
    }
    path.rsplit('/').next()
}

struct Heredoc {
    end: Zeroizing<String>,
    strip_tabs: bool,
}

fn record_heredocs(
    mut arguments: &str,
    escape: char,
    heredocs: &mut VecDeque<Heredoc>,
) -> Result<(), DocumentError> {
    while !arguments.is_empty() {
        let word = take_word(&mut arguments, escape)?;
        if let Some(end) = word
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .strip_prefix("<<")
        {
            if end.starts_with('<') {
                continue;
            }
            let (end, strip_tabs) = end
                .strip_prefix('-')
                .map_or((end, false), |end| (end, true));
            let end = match end.chars().next() {
                Some(quote @ ('\'' | '"')) => unquote(end, quote),
                _ => end,
            };
            if end.is_empty()
                || !end
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return Err(DocumentError::Invalid);
            }
            if heredocs.len() == MAX_HEREDOCS || end.len() > 128 {
                return Err(DocumentError::Limit);
            }
            heredocs.push_back(Heredoc {
                end: Zeroizing::new(end.to_owned()),
                strip_tabs,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_build_credentials_without_expanding_values() {
        use CredentialValueKind::{Empty, Literal, Reference, Unclassified};
        for (line, expected) in [
            ("ARG APP_TOKEN", Reference),
            ("ARG APP_TOKEN=", Empty),
            ("ARG APP_TOKEN=\"with a space\"", Literal),
            ("ARG APP_TOKEN=$SOURCE_TOKEN", Reference),
            ("ARG APP_TOKEN=prefix-$SOURCE_TOKEN", Unclassified),
            ("ENV APP_TOKEN=''", Empty),
            ("ENV APP_TOKEN='with a space' OTHER=value", Literal),
            ("ENV APP_TOKEN $SOURCE_TOKEN", Reference),
            ("ENV APP_TOKEN='$SOURCE_TOKEN'", Literal),
            ("ENV APP_TOKEN=\\$SOURCE_TOKEN", Literal),
            ("ENV APP_TOKEN ''", Empty),
            ("ENV APP_TOKEN a legacy value", Literal),
            ("RUN --mount=type=secret,id=fixture true", Reference),
            (
                "RUN --mount=target=/fixture,type=ssh --network=none true",
                Reference,
            ),
        ] {
            let input = format!("FROM scratch AS work\n{line}\n");
            let hint = detect(&input).unwrap();
            assert_eq!(hint.format, Format::Dockerfile, "{line}");
            assert_eq!(hint.credential_value_kinds, expected.into(), "{line}");
        }
        let input = concat!(
            "# syntax=docker/dockerfile:1\n",
            "# escape=\x60\n",
            "arg APP_TOKEN=fixture\n",
            "from --platform=$BUILDPLATFORM scratch as work\n",
            "env BUILD_PASSWORD=$SOURCE_TOKEN \x60\n",
            "# ignored comment\n",
            "    OTHER=plain\n",
            "FROM work AS final\n",
        );
        let hint = detect(input).unwrap();
        let mut expected = CredentialValueKinds::from(Literal);
        expected |= Reference.into();
        assert_eq!(hint.credential_value_kinds, expected);
    }

    #[test]
    fn consumes_heredocs_and_ignores_shell_tokens_outside_builder_flags() {
        let sample = concat!(
            "FROM scratch\n",
            "RUN cat <<'FIRST' <<-SECOND\n",
            "ENV APP_TOKEN=decoy\n",
            "FIRST\n",
            "\tARG BUILD_PASSWORD=decoy\n",
            "\tSECOND\n",
            "COPY <<EOF /fixture\n",
            "RUN --mount=type=secret,id=decoy true\n",
            "EOF\n",
            "ONBUILD RUN cat <<DEFERRED\n",
            "ENV APP_TOKEN=decoy\n",
            "DEFERRED\n",
            "RUN echo '--mount=type=secret,id=decoy'\n",
            "RUN --mount=target=\"/a,type=secret\",type=cache true\n",
            "RUN [\"echo\", \"<<not_a_builder_heredoc\"]\n",
        );
        let hint = detect(sample).unwrap();
        assert_eq!(hint.format, Format::Dockerfile);
        assert!(hint.credential_value_kinds.is_empty());
    }

    #[test]
    fn requires_a_stage_and_discards_incomplete_declarations() {
        for ordinary in ["ARG APP_TOKEN=fixture\n", "from an ordinary sentence\n"] {
            assert!(detect(ordinary).is_none());
        }
        for malformed in [
            "FROM scratch\nARG APP_TOKEN=fixture\nENV EXTRA='unterminated\n",
            "FROM scratch\nARG APP_TOKEN=fixture\nRUN cat <<EOF\nnot terminated\n",
            "FROM scratch\nRUN --mount=type=secret,type=cache true\n",
            "FROM scratch\nENV APP_TOKEN=first \\",
        ] {
            let hint = detect(malformed).unwrap();
            assert_eq!(hint.format, Format::Malformed, "{malformed}");
            assert!(hint.credential_value_kinds.is_empty());
        }
        let over_limit = format!("FROM scratch\n{}", "RUN true\n".repeat(MAX_INSTRUCTIONS));
        let hint = detect(&over_limit).unwrap();
        assert_eq!(hint.format, Format::DocumentLimit);
        assert!(hint.credential_value_kinds.is_empty());
    }
}
