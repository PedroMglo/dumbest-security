//! A bounded, duplicate-free tree for sealed manifest source adapters.
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use std::{collections::BTreeMap, fmt, str::Chars};
use yaml_rust2::{
    parser::{Event, Parser},
    scanner::TScalarStyle,
};
use zeroize::Zeroizing;

const MAX_DEPTH: u8 = 24;
const MAX_NODES: usize = 8192;
const MAX_CHILDREN: usize = 256;
const MAX_KEY: usize = 256;
const MAX_DOCUMENTS: usize = 64;

pub(super) enum Value {
    Map(BTreeMap<String, Value>),
    List(Vec<Value>),
    Text(Zeroizing<String>),
    Boolean(bool),
    Null,
    Other,
}

impl Value {
    pub(super) fn map(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    pub(super) fn get(&self, key: &str) -> Option<&Self> {
        self.map()?.get(key)
    }

    pub(super) fn list(&self) -> Option<&[Self]> {
        match self {
            Self::List(list) => Some(list),
            _ => None,
        }
    }

    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            _ => None,
        }
    }

    pub(super) fn boolean(&self) -> Option<bool> {
        match self {
            Self::Boolean(value) => Some(*value),
            _ => None,
        }
    }
}

fn insert(map: &mut BTreeMap<String, Value>, key: String, value: Value) -> Option<()> {
    if key.is_empty() || key.len() > MAX_KEY || map.len() >= MAX_CHILDREN {
        return None;
    }
    if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(key) {
        entry.insert(value);
        Some(())
    } else {
        None
    }
}

struct Budget(usize);

impl Budget {
    fn spend(&mut self, depth: u8) -> Option<()> {
        if depth > MAX_DEPTH || self.0 == 0 {
            return None;
        }
        self.0 -= 1;
        Some(())
    }
}

struct Json<'a> {
    depth: u8,
    budget: &'a mut Budget,
}

impl Json<'_> {
    fn child(&mut self) -> Json<'_> {
        Json {
            depth: self.depth + 1,
            budget: self.budget,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Json<'_> {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.budget
            .spend(self.depth)
            .ok_or_else(|| D::Error::custom("document limit"))?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Json<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded manifest data")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut source: A) -> Result<Value, A::Error> {
        let mut map = BTreeMap::new();
        while let Some(key) = source.next_key::<String>()? {
            let value = source.next_value_seed(self.child())?;
            insert(&mut map, key, value).ok_or_else(|| A::Error::custom("invalid field"))?;
        }
        Ok(Value::Map(map))
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut source: A) -> Result<Value, A::Error> {
        let mut list = Vec::new();
        while let Some(value) = source.next_element_seed(self.child())? {
            if list.len() == MAX_CHILDREN {
                return Err(A::Error::custom("list limit"));
            }
            list.push(value);
        }
        Ok(Value::List(list))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::Text(Zeroizing::new(value)))
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Boolean(value))
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Other)
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Other)
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Other)
    }
}

fn next(parser: &mut Parser<Chars<'_>>) -> Option<Event> {
    parser.next_token().ok().map(|(event, _)| event)
}

fn yaml_value(
    parser: &mut Parser<Chars<'_>>,
    event: Event,
    budget: &mut Budget,
    depth: u8,
) -> Option<Value> {
    budget.spend(depth)?;
    match event {
        Event::MappingStart(0, None) => {
            let mut map = BTreeMap::new();
            loop {
                let key = match next(parser)? {
                    Event::MappingEnd => break,
                    Event::Scalar(key, style, 0, None)
                        if key != "<<" && scalar_is_string(&key, style) =>
                    {
                        key
                    }
                    _ => return None,
                };
                let event = next(parser)?;
                let value = yaml_value(parser, event, budget, depth + 1)?;
                insert(&mut map, key, value)?;
            }
            Some(Value::Map(map))
        }
        Event::SequenceStart(0, None) => {
            let mut list = Vec::new();
            loop {
                let event = next(parser)?;
                if event == Event::SequenceEnd {
                    break;
                }
                if list.len() == MAX_CHILDREN {
                    return None;
                }
                list.push(yaml_value(parser, event, budget, depth + 1)?);
            }
            Some(Value::List(list))
        }
        Event::Scalar(text, style, 0, None) => {
            let text = Zeroizing::new(text);
            if style != TScalarStyle::Plain {
                return Some(Value::Text(text));
            }
            Some(match yaml_rust2::Yaml::from_str(&text) {
                yaml_rust2::Yaml::Null => Value::Null,
                yaml_rust2::Yaml::Boolean(value) => Value::Boolean(value),
                yaml_rust2::Yaml::String(value) => {
                    let value = Zeroizing::new(value);
                    if matches!(value.as_str(), "" | "Null" | "NULL") {
                        Value::Null
                    } else {
                        Value::Text(value)
                    }
                }
                _ => Value::Other,
            })
        }
        _ => None,
    }
}

fn scalar_is_string(value: &str, style: TScalarStyle) -> bool {
    if style != TScalarStyle::Plain {
        return true;
    }
    match yaml_rust2::Yaml::from_str(value) {
        yaml_rust2::Yaml::String(copy) => !matches!(Zeroizing::new(copy).as_str(), "Null" | "NULL"),
        _ => false,
    }
}

pub(super) fn decode(text: &str) -> Option<Vec<Value>> {
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let mut budget = Budget(MAX_NODES);
    if text.starts_with(['{', '[']) {
        let mut parser = serde_json::Deserializer::from_str(text);
        let root = Json {
            depth: 0,
            budget: &mut budget,
        }
        .deserialize(&mut parser)
        .ok()?;
        parser.end().ok()?;
        return Some(vec![root]);
    }
    if text.lines().any(|line| line.starts_with('%')) {
        return None;
    }
    let mut parser = Parser::new_from_str(text);
    if next(&mut parser)? != Event::StreamStart {
        return None;
    }
    let mut documents = Vec::new();
    loop {
        match next(&mut parser)? {
            Event::StreamEnd => return (!documents.is_empty()).then_some(documents),
            Event::DocumentStart if documents.len() < MAX_DOCUMENTS => {
                let root = next(&mut parser)?;
                documents.push(yaml_value(&mut parser, root, &mut budget, 0)?);
                if next(&mut parser)? != Event::DocumentEnd {
                    return None;
                }
            }
            _ => return None,
        }
    }
}
