//! Bounded INI subsets with borrowed names and values.
use super::{MAX_KEY_BYTES, MAX_MAP_ENTRIES};

const MAX_SECTIONS: usize = 32;
const MAX_LINES: usize = 256;

pub(super) struct Section<'a> {
    pub name: &'a str,
    pub options: Vec<Setting<'a>>,
}

pub(super) struct Setting<'a> {
    pub key: &'a str,
    indent: usize,
    lines: Vec<&'a str>,
}

impl<'a> Setting<'a> {
    pub fn words(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.lines
            .iter()
            .flat_map(|line| line.split_ascii_whitespace())
    }

    pub fn scalar(&self) -> Option<&'a str> {
        match self.lines.as_slice() {
            [value] => Some(value),
            _ => None,
        }
    }
}

pub(super) fn settings_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|line| {
        let line = line.trim_start();
        !line.is_empty() && !line.starts_with(['#', ';'])
    })
}

pub(super) fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_KEY_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(super) fn section_body(line: &str) -> Option<&str> {
    line.strip_prefix('[')?.strip_suffix(']')
}

pub(super) fn parse<'a>(
    text: &'a str,
    section_name: impl Fn(&'a str) -> Option<&'a str>,
) -> Option<Vec<Section<'a>>> {
    let mut sections: Vec<Section<'_>> = Vec::new();
    let mut assignments = 0;
    for (index, raw) in settings_lines(text).enumerate() {
        if index >= MAX_LINES {
            return None;
        }
        let left = raw.trim_start_matches([' ', '\t']);
        let line = left.trim_end_matches([' ', '\t']);
        let indent = raw.len() - left.len();
        let previous = sections
            .last_mut()
            .and_then(|section| section.options.last_mut());
        if let Some(previous) = previous.filter(|previous| indent > previous.indent) {
            previous.lines.push(line);
            continue;
        }
        if let Some(name) = section_name(line) {
            if name == "DEFAULT"
                || sections.len() >= MAX_SECTIONS
                || sections.iter().any(|section| section.name == name)
            {
                return None;
            }
            sections.push(Section {
                name,
                options: Vec::new(),
            });
            continue;
        }
        let section = sections.last_mut()?;
        let (key, value) = line.split_once(['=', ':'])?;
        let key = key.trim_end_matches([' ', '\t']);
        if !identifier(key)
            || assignments >= MAX_MAP_ENTRIES
            || section
                .options
                .iter()
                .any(|option| option.key.eq_ignore_ascii_case(key))
        {
            return None;
        }
        assignments += 1;
        section.options.push(Setting {
            key,
            indent,
            lines: vec![value.trim_matches([' ', '\t'])],
        });
    }
    (assignments > 0).then_some(sections)
}
