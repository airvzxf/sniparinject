//! A value of the settings or of the game data.
//!
//! The values compare and print as the values of the Python version did, so
//! both versions give the same output: `1 == 1.0 == true`, `str(True)` is
//! `True`, a float prints its shortest form (`0.1`, `1e+16`) and bytes print
//! as `b'..'`.

use std::fmt::{self, Write as _};

/// A value read from the settings or from the game data.
#[derive(Clone, Debug)]
pub enum Value {
    /// No value, `null` or `~` in the settings.
    None,
    /// `Yes`, `No`, `true`, `off`, …
    Bool(bool),
    /// A whole number.
    Int(i128),
    /// A number with decimals.
    Float(f64),
    /// Text.
    Str(String),
    /// Raw bytes of the game data.
    Bytes(Vec<u8>),
    /// A list.
    List(Vec<Value>),
    /// A mapping.
    Map(Map),
}

/// A mapping that keeps the order of its keys.
#[derive(Clone, Debug, Default)]
pub struct Map(Vec<(Value, Value)>);

/// An empty mapping, for the settings that are missing.
pub static EMPTY_MAP: Map = Map(Vec::new());

impl Map {
    /// The value of a key, compared as Python compares the keys of a `dict`.
    #[must_use]
    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k.py_eq(key)).map(|(_, v)| v)
    }

    /// The value of a text key.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&Value> {
        self.0
            .iter()
            .find(|(k, _)| matches!(k, Value::Str(s) if s == key))
            .map(|(_, v)| v)
    }

    /// Set the value of a key. An existing key keeps its place.
    pub fn insert(&mut self, key: Value, value: Value) {
        match self.0.iter_mut().find(|(k, _)| k.py_eq(&key)) {
            Some(entry) => entry.1 = value,
            None => self.0.push((key, value)),
        }
    }

    /// Is the mapping empty?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The keys and values, in order.
    pub fn iter(&self) -> impl Iterator<Item = &(Value, Value)> {
        self.0.iter()
    }
}

impl Value {
    /// Is the value true, as Python decides it?
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Value::None => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0,
            Value::Str(s) => !s.is_empty(),
            Value::Bytes(b) => !b.is_empty(),
            Value::List(l) => !l.is_empty(),
            Value::Map(m) => !m.is_empty(),
        }
    }

    /// The value of a text key, when the value is a mapping.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(map) => map.get_str(key),
            _ => None,
        }
    }

    /// The mapping, or an empty one when the value is not a mapping.
    #[must_use]
    pub fn as_map(&self) -> &Map {
        match self {
            Value::Map(map) => map,
            _ => &EMPTY_MAP,
        }
    }

    /// Compare two values as Python does: the numbers compare by value.
    #[must_use]
    pub fn py_eq(&self, other: &Value) -> bool {
        match (self.as_number(), other.as_number()) {
            (Some(Number::Int(a)), Some(Number::Int(b))) => return a == b,
            (Some(a), Some(b)) => return a.to_f64() == b.to_f64(),
            (Some(_), None) | (None, Some(_)) => return false,
            (None, None) => {}
        }

        match (self, other) {
            (Value::None, Value::None) => true,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bytes(a), Value::Bytes(b)) => a == b,
            (Value::List(a), Value::List(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.py_eq(y))
            }
            (Value::Map(a), Value::Map(b)) => {
                a.0.len() == b.0.len()
                    && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| v.py_eq(w)))
            }
            _ => false,
        }
    }

    fn as_number(&self) -> Option<Number> {
        match self {
            Value::Bool(b) => Some(Number::Int(i128::from(*b))),
            Value::Int(i) => Some(Number::Int(*i)),
            Value::Float(f) => Some(Number::Float(*f)),
            _ => None,
        }
    }

    /// The text of the value, as Python's `str()` writes it.
    #[must_use]
    pub fn py_str(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            other => other.py_repr(),
        }
    }

    /// The value as Python's `repr()` writes it.
    #[must_use]
    pub fn py_repr(&self) -> String {
        match self {
            Value::None => "None".to_owned(),
            Value::Bool(true) => "True".to_owned(),
            Value::Bool(false) => "False".to_owned(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => float_repr(*f),
            Value::Str(s) => str_repr(s),
            Value::Bytes(b) => bytes_repr(b),
            Value::List(items) => {
                let items: Vec<String> = items.iter().map(Value::py_repr).collect();
                format!("[{}]", items.join(", "))
            }
            Value::Map(map) => {
                let items: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k.py_repr(), v.py_repr()))
                    .collect();
                format!("{{{}}}", items.join(", "))
            }
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.py_str())
    }
}

#[derive(Clone, Copy)]
enum Number {
    Int(i128),
    Float(f64),
}

impl Number {
    #[allow(clippy::cast_precision_loss)]
    fn to_f64(self) -> f64 {
        match self {
            Number::Int(i) => i as f64,
            Number::Float(f) => f,
        }
    }
}

/// Write a float as Python's `repr()`: the shortest text that reads back as
/// the same number, with an exponent below `1e-4` and from `1e16`.
#[must_use]
pub fn float_repr(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_owned();
    }

    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();

    if (-4..16).contains(&exponent) {
        let point = exponent + 1;
        let length = i32::try_from(digits.len()).unwrap_or(i32::MAX);
        let text = if point <= 0 {
            format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
        } else if point >= length {
            format!(
                "{digits}{}.0",
                "0".repeat((point - length).unsigned_abs() as usize)
            )
        } else {
            let (whole, decimals) = digits.split_at(point.unsigned_abs() as usize);
            format!("{whole}.{decimals}")
        };
        return format!("{sign}{text}");
    }

    let (first, rest) = digits.split_at(1);
    let rest = if rest.is_empty() {
        String::new()
    } else {
        format!(".{rest}")
    };
    let exponent_sign = if exponent < 0 { '-' } else { '+' };
    format!(
        "{sign}{first}{rest}e{exponent_sign}{:02}",
        exponent.unsigned_abs()
    )
}

/// Write bytes as Python's `repr()`, for example `b'AB\x00'`.
#[must_use]
pub fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut text = format!("b{quote}");
    for &byte in bytes {
        match byte {
            b'\\' => text.push_str("\\\\"),
            b'\t' => text.push_str("\\t"),
            b'\n' => text.push_str("\\n"),
            b'\r' => text.push_str("\\r"),
            _ if char::from(byte) == quote => {
                text.push('\\');
                text.push(quote);
            }
            0x20..0x7f => text.push(char::from(byte)),
            _ => {
                let _ = write!(text, "\\x{byte:02x}");
            }
        }
    }
    text.push(quote);
    text
}

/// Write text as Python's `repr()`, for example `'name'`.
#[must_use]
pub fn str_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut text = String::from(quote);
    for character in value.chars() {
        match character {
            '\\' => text.push_str("\\\\"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            _ if character == quote => {
                text.push('\\');
                text.push(quote);
            }
            _ if character.is_control() => {
                let code = u32::from(character);
                let _ = if code < 0x100 {
                    write!(text, "\\x{code:02x}")
                } else {
                    write!(text, "\\u{code:04x}")
                };
            }
            _ => text.push(character),
        }
    }
    text.push(quote);
    text
}

/// Write a whole number as Python's `hex()`, for example `0x7e` or `-0x5`.
#[must_use]
pub fn int_hex(value: i128) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("0x{value:x}")
    }
}

/// Write bytes as lowercase hexadecimal digits, as Python's `bytes.hex()`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_print_as_python() {
        let cases = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.1, "1.1"),
            (1.0, "1.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (123_456_789_012_345.6, "123456789012345.6"),
            (0.0001, "0.0001"),
            (0.000_01, "1e-05"),
            (f64::from(1.1_f32), "1.100000023841858"),
            (-2.5e-300, "-2.5e-300"),
            (f64::NAN, "nan"),
            (f64::NEG_INFINITY, "-inf"),
        ];
        for (value, text) in cases {
            assert_eq!(float_repr(value), text);
        }
    }

    #[test]
    fn bytes_and_text_print_as_python() {
        assert_eq!(bytes_repr(b"a\x00\xff'"), r#"b"a\x00\xff'""#);
        assert_eq!(bytes_repr(b"'\""), r#"b'\'"'"#);
        assert_eq!(bytes_repr(b"\\\t"), r"b'\\\t'");
        assert_eq!(str_repr("it's"), r#""it's""#);
        assert_eq!(str_repr("a\u{7}é"), r"'a\x07é'");
    }

    #[test]
    fn numbers_compare_by_value() {
        assert!(Value::Int(1).py_eq(&Value::Bool(true)));
        assert!(Value::Float(2.0).py_eq(&Value::Int(2)));
        assert!(!Value::Float(f64::NAN).py_eq(&Value::Float(f64::NAN)));
        assert!(!Value::Str("1".into()).py_eq(&Value::Int(1)));
    }

    #[test]
    fn containers_print_as_python() {
        let mut map = Map::default();
        map.insert(Value::Int(1), Value::Str("a".into()));
        map.insert(
            Value::Bool(true),
            Value::List(vec![Value::None, Value::Float(0.5)]),
        );
        assert_eq!(Value::Map(map).py_str(), "{1: [None, 0.5]}");
        assert_eq!(int_hex(-5), "-0x5");
        assert_eq!(hex(&[0, 0xab]), "00ab");
    }
}
