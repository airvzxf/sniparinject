//! Read YAML with the rules of YAML 1.1, as the settings were always read.
//!
//! YAML 1.1 reads `Yes`, `No`, `on` and `off` as booleans, `0x7e` as a
//! number and `010` as an octal number. The YAML 1.2 parsers read some of
//! them as text, so the plain scalars are resolved here.

use std::collections::HashMap;
use std::sync::LazyLock;

use fancy_regex::Regex;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

use crate::value::{Map, Value};

static INT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$",
    )
    .expect("valid regular expression")
});

static FLOAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$",
    )
    .expect("valid regular expression")
});

const TRUE: [&str; 9] = [
    "yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON",
];
const FALSE: [&str; 9] = [
    "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF",
];
const NULL: [&str; 5] = ["", "~", "null", "Null", "NULL"];

/// Read a YAML document. An empty document is `Value::None`.
///
/// # Errors
///
/// The text is not valid YAML, has more than one document, or uses a list
/// or a mapping as a key.
pub fn load(text: &str) -> Result<Value, String> {
    let mut builder = Builder::default();
    Parser::new_from_str(text)
        .load(&mut builder, true)
        .map_err(|error| error.to_string())?;
    if let Some(error) = builder.error {
        return Err(error);
    }

    match builder.documents.len() {
        0 => Ok(Value::None),
        1 => Ok(builder.documents.remove(0)),
        _ => Err("The YAML file has more than one document.".to_owned()),
    }
}

enum Frame {
    List(Vec<Value>, usize),
    Map(Map, Option<Value>, usize),
}

#[derive(Default)]
struct Builder {
    stack: Vec<Frame>,
    anchors: HashMap<usize, Value>,
    documents: Vec<Value>,
    error: Option<String>,
}

impl Builder {
    fn add(&mut self, value: Value, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, value.clone());
        }
        match self.stack.last_mut() {
            None => self.documents.push(value),
            Some(Frame::List(items, _)) => items.push(value),
            Some(Frame::Map(map, key, _)) => match key.take() {
                Some(key) => map.insert(key, value),
                None if matches!(value, Value::List(_) | Value::Map(_)) => {
                    self.error
                        .get_or_insert("A YAML key can not be a list or a mapping.".to_owned());
                }
                None => *key = Some(value),
            },
        }
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, event: Event, _mark: Marker) {
        match event {
            Event::Scalar(text, style, anchor, tag) => {
                let is_text = tag.is_some_and(|tag| tag.suffix == "str");
                let value = if is_text || style != TScalarStyle::Plain {
                    Value::Str(text)
                } else {
                    resolve(&text)
                };
                self.add(value, anchor);
            }
            Event::Alias(anchor) => {
                let value = self.anchors.get(&anchor).cloned().unwrap_or(Value::None);
                self.add(value, 0);
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::List(Vec::new(), anchor)),
            Event::MappingStart(anchor, _) => {
                self.stack.push(Frame::Map(Map::default(), None, anchor));
            }
            Event::SequenceEnd | Event::MappingEnd => match self.stack.pop() {
                Some(Frame::List(items, anchor)) => self.add(Value::List(items), anchor),
                Some(Frame::Map(map, _, anchor)) => self.add(Value::Map(map), anchor),
                None => {}
            },
            _ => {}
        }
    }
}

/// Resolve a plain scalar: null, boolean, number or text.
fn resolve(text: &str) -> Value {
    if NULL.contains(&text) {
        return Value::None;
    }
    if TRUE.contains(&text) {
        return Value::Bool(true);
    }
    if FALSE.contains(&text) {
        return Value::Bool(false);
    }
    if INT.is_match(text).unwrap_or(false) {
        if let Some(number) = parse_int(text) {
            return Value::Int(number);
        }
    }
    if FLOAT.is_match(text).unwrap_or(false) {
        if let Some(number) = parse_float(text) {
            return Value::Float(number);
        }
    }

    Value::Str(text.to_owned())
}

fn split_sign(text: &str) -> (bool, String) {
    let digits = text.replace('_', "");
    match digits.strip_prefix('-') {
        Some(rest) => (true, rest.to_owned()),
        None => (
            false,
            digits.strip_prefix('+').unwrap_or(&digits).to_owned(),
        ),
    }
}

fn parse_int(text: &str) -> Option<i128> {
    let (negative, digits) = split_sign(text);
    let number = if digits == "0" {
        0
    } else if let Some(binary) = digits.strip_prefix("0b") {
        i128::from_str_radix(binary, 2).ok()?
    } else if let Some(hexadecimal) = digits.strip_prefix("0x") {
        i128::from_str_radix(hexadecimal, 16).ok()?
    } else if let Some(octal) = digits.strip_prefix('0') {
        i128::from_str_radix(octal, 8).ok()?
    } else if digits.contains(':') {
        digits.split(':').try_fold(0_i128, |total, part| {
            total
                .checked_mul(60)?
                .checked_add(part.parse::<i128>().ok()?)
        })?
    } else {
        digits.parse().ok()?
    };

    Some(if negative { -number } else { number })
}

fn parse_float(text: &str) -> Option<f64> {
    let (negative, digits) = split_sign(&text.to_lowercase());
    let number = if digits == ".inf" {
        f64::INFINITY
    } else if digits == ".nan" {
        return Some(f64::NAN);
    } else if digits.contains(':') {
        digits.split(':').try_fold(0.0, |total, part| {
            Some(total * 60.0 + part.parse::<f64>().ok()?)
        })?
    } else {
        digits.parse().ok()?
    };

    Some(if negative { -number } else { number })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(text: &str) -> String {
        load(&format!("key: {text}"))
            .unwrap()
            .get("key")
            .unwrap()
            .py_repr()
    }

    #[test]
    fn plain_scalars_follow_yaml_1_1() {
        let cases = [
            ("Yes", "True"),
            ("off", "False"),
            ("~", "None"),
            ("0x7e", "126"),
            ("010", "8"),
            ("0b101", "5"),
            ("1_000", "1000"),
            ("-1:30", "-90"),
            ("08", "'08'"),
            ("1.5", "1.5"),
            ("1e5", "'1e5'"),
            ("1.0e+3", "1000.0"),
            ("-.inf", "-inf"),
            ("'Yes'", "'Yes'"),
            ("!!str 12", "'12'"),
        ];
        for (text, repr) in cases {
            assert_eq!(scalar(text), repr, "{text}");
        }
    }

    #[test]
    fn anchors_and_keys() {
        let value = load("a: &x {1: one}\nb: *x\n0x7e: Yes\n").unwrap();
        assert_eq!(
            value.py_repr(),
            "{'a': {1: 'one'}, 'b': {1: 'one'}, 126: True}"
        );
        assert!(matches!(load("").unwrap(), Value::None));
        assert!(load("a: [").is_err());
        assert!(load("? [1]\n: 2\n").is_err());
    }
}
