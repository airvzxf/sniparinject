//! Build the packets of the `Inject` settings: the bytes that a key
//! combination sends to the client or to the server.

use std::fmt;
use std::str::FromStr;

use evdev::KeyCode;

use crate::game::{
    Format, GameError, is_rest, length_size, size_count, struct_format, struct_label,
};
use crate::structs::{REPEAT_TYPE, StructType};
use crate::value::{Map, Value};

/// The key names that mean the key on either side of the keyboard.
const EITHER_SIDE: [(&str, [KeyCode; 2]); 4] = [
    ("ctrl", [KeyCode::KEY_LEFTCTRL, KeyCode::KEY_RIGHTCTRL]),
    ("shift", [KeyCode::KEY_LEFTSHIFT, KeyCode::KEY_RIGHTSHIFT]),
    ("alt", [KeyCode::KEY_LEFTALT, KeyCode::KEY_RIGHTALT]),
    ("meta", [KeyCode::KEY_LEFTMETA, KeyCode::KEY_RIGHTMETA]),
];

/// Where an injected packet goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// To the server, as if the client sent it.
    Node,
    /// To the client, as if the server sent it.
    Host,
}

impl Side {
    pub(crate) fn from_value(value: Option<&Value>) -> Option<Self> {
        match value {
            Some(Value::Str(side)) if side == "node" => Some(Self::Node),
            Some(Value::Str(side)) if side == "host" => Some(Self::Host),
            _ => None,
        }
    }

    /// The name of the side in the settings.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Host => "host",
        }
    }
}

/// One key combination of the `Inject` settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    /// The key combination as written in the settings.
    pub keys: String,
    /// Where the packet goes.
    pub side: Side,
    /// The bytes of the packet.
    pub data: Vec<u8>,
}

impl fmt::Display for Injection {
    /// For example `rightctrl+1 -> node 7d 00`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", self.keys, self.side.name())?;
        for byte in &self.data {
            write!(f, " {byte:02x}")?;
        }
        Ok(())
    }
}

/// Build the packet of every key combination of the `Inject` settings.
///
/// # Errors
///
/// Every problem found, one message each.
pub fn build_injections(settings: &Map) -> Result<Vec<Injection>, Vec<String>> {
    let inject = match settings.get_str("Inject") {
        None | Some(Value::None) => return Ok(Vec::new()),
        Some(Value::Map(inject)) => inject,
        Some(_) => return Err(vec!["Inject must be a mapping.".to_owned()]),
    };

    let mut problems = Vec::new();
    if let Some(device) = inject.get_str("device")
        && !matches!(device, Value::None | Value::Str(_))
    {
        problems.push(format!(
            "Inject.device `{device}` must be a path, for example /dev/input/event3."
        ));
    }

    let keys = match inject.get_str("keys") {
        Some(Value::Map(keys)) if !keys.is_empty() => keys.iter().collect(),
        _ => {
            problems.push("Inject.keys must be a mapping of key combinations.".to_owned());
            Vec::new()
        }
    };

    let mut injections = Vec::with_capacity(keys.len());
    for (combination, packet) in keys {
        match build_injection(settings, combination, packet) {
            Ok(injection) => injections.push(injection),
            Err(problem) => problems.push(problem),
        }
    }

    if problems.is_empty() {
        Ok(injections)
    } else {
        Err(problems)
    }
}

/// Pack a packet of the `Game.<side>.actions` settings from its id and the
/// values of its structs, one value for each struct, as the `values` of an
/// `Inject` key.
///
/// # Errors
///
/// The id is not an action of the side, or the values do not fit its
/// structs.
pub fn pack_packet(
    settings: &Map,
    side: Side,
    id: u16,
    values: &[Value],
) -> Result<Vec<u8>, String> {
    pack(
        settings,
        "Injector",
        side,
        &Value::Int(id.into()),
        Some(&Value::List(values.to_vec())),
    )
}

/// Split a key combination into its key names, in lower case. The last
/// name is the key that sends the packet, the others are held down.
///
/// # Errors
///
/// The combination is not text or a number, or it has an empty name.
pub fn parse_keys(combination: &Value) -> Result<Vec<String>, String> {
    let names: Vec<String> = match combination {
        Value::Str(_) | Value::Int(_) => combination
            .py_str()
            .to_lowercase()
            .split('+')
            .map(|name| name.trim().to_owned())
            .collect(),
        _ => Vec::new(),
    };
    if names.is_empty() || names.iter().any(String::is_empty) {
        return Err(format!(
            "Inject.keys `{combination}` must be key names joined with `+`, for example rightctrl+1."
        ));
    }

    Ok(names)
}

/// The codes of a key name in lower case: `ctrl`, `shift`, `alt` and
/// `meta` have the codes of both sides, the other names are the Linux
/// input keys without `KEY_`.
///
/// # Errors
///
/// The key name is not known.
pub fn key_codes(name: &str) -> Result<Vec<KeyCode>, String> {
    if let Some((_, codes)) = EITHER_SIDE.iter().find(|(either, _)| *either == name) {
        return Ok(codes.to_vec());
    }

    KeyCode::from_str(&format!("KEY_{}", name.to_uppercase()))
        .map(|code| vec![code])
        .map_err(|_| {
            format!(
                "Inject.keys: the key `{name}` is not known. Use the names of the Linux input keys without KEY_, for example rightctrl, f5 or 1."
            )
        })
}

fn build_injection(
    settings: &Map,
    combination: &Value,
    packet: &Value,
) -> Result<Injection, String> {
    parse_keys(combination)?;
    let name = format!("Inject.keys.{combination}");
    let Value::Map(packet) = packet else {
        return Err(format!("{name} must be a mapping."));
    };

    let side_value = packet.get_str("side");
    let Some(side) = Side::from_value(side_value) else {
        let side = side_value.unwrap_or(&Value::None);
        return Err(format!("{name}.side `{side}` must be node or host."));
    };

    let data = match (packet.get_str("raw"), packet.get_str("packet")) {
        (Some(raw), None) => parse_raw(&name, raw)?,
        (None, Some(packet_id)) => {
            pack(settings, &name, side, packet_id, packet.get_str("values"))?
        }
        _ => return Err(format!("{name} needs `raw` or `packet`, not both.")),
    };

    Ok(Injection {
        keys: combination.py_str(),
        side,
        data,
    })
}

/// Read hexadecimal bytes, with spaces between the bytes, for example `7e 00`.
pub(crate) fn parse_raw(name: &str, raw: &Value) -> Result<Vec<u8>, String> {
    let fail = || format!("{name}.raw `{raw}` must be hexadecimal bytes, for example 7e 00.");
    let Value::Str(text) = raw else {
        return Err(fail());
    };

    let mut data = Vec::new();
    for word in text.split_ascii_whitespace() {
        if word.len() % 2 != 0 || !word.is_ascii() {
            return Err(fail());
        }
        for pair in word.as_bytes().chunks(2) {
            let pair = std::str::from_utf8(pair).map_err(|_| fail())?;
            data.push(u8::from_str_radix(pair, 16).map_err(|_| fail())?);
        }
    }
    if data.is_empty() {
        return Err(fail());
    }

    Ok(data)
}

/// Pack the id and the values of a packet with the structs of its action.
/// The id is two bytes in little endian; a variable length action adds the
/// total length of the packet after the id.
pub(crate) fn pack(
    settings: &Map,
    name: &str,
    side: Side,
    packet_id: &Value,
    values: Option<&Value>,
) -> Result<Vec<u8>, String> {
    let actions = settings
        .get_str("Game")
        .and_then(|game| game.get(side.name()))
        .and_then(|side| side.get("actions"))
        .map_or(&crate::value::EMPTY_MAP, Value::as_map);
    let action = match packet_id {
        Value::Int(id) => u16::try_from(*id).ok().zip(actions.get(packet_id)),
        _ => None,
    };
    let Some((id, action)) = action else {
        return Err(format!(
            "{name}.packet `{packet_id}` is not an action of Game.{}.actions.",
            side.name()
        ));
    };

    let structs = match action.get("structs") {
        Some(Value::List(structs)) => structs.as_slice(),
        _ => &[],
    };
    let values = match values {
        None | Some(Value::None) => Some(&[][..]),
        Some(Value::List(values)) => Some(values.as_slice()),
        Some(_) => None,
    };
    let Some(values) = values.filter(|values| values.len() == structs.len()) else {
        return Err(format!(
            "{name}.values must be a list with {} values, one for each struct of the action 0x{id:x}.",
            structs.len()
        ));
    };

    let fail = |reason: String| {
        let values = Value::List(values.to_vec()).py_repr();
        format!("{name}.values {values} do not fit the structs of the action 0x{id:x}: {reason}.")
    };
    let mut body = Vec::new();
    for (index, (field, value)) in structs.iter().zip(values).enumerate() {
        let number = index + 1;
        let format = value_format(field, number, value)?;
        pack_struct(&format, value, &mut body).map_err(|reason| {
            fail(format!(
                "the struct {} {reason}",
                struct_label(field, number)
            ))
        })?;
    }

    let mut data = id.to_le_bytes().to_vec();
    if action.get("variable_length").is_some_and(Value::truthy) {
        let length_bytes = length_size(action.get("length_size"));
        data.resize(2 + length_bytes, 0);
        data.extend(body);
        write_length(&mut data, length_bytes).map_err(fail)?;
        return Ok(data);
    }
    data.extend(body);
    Ok(data)
}

/// Write the total length of a variable length packet after its id, in the
/// `size` bytes that its action gives to the length.
fn write_length(data: &mut [u8], size: usize) -> Result<(), String> {
    let too_long = |max: u64| format!("the packet is longer than {max} bytes");
    if size == 4 {
        let length = u32::try_from(data.len()).map_err(|_| too_long(u32::MAX.into()))?;
        data[2..6].copy_from_slice(&length.to_le_bytes());
    } else {
        let length = u16::try_from(data.len()).map_err(|_| too_long(u16::MAX.into()))?;
        data[2..4].copy_from_slice(&length.to_le_bytes());
    }
    Ok(())
}

/// The format to pack a value with. A struct with `size: rest` takes the size
/// of the value.
fn value_format(field: &Value, number: usize, value: &Value) -> Result<Format, String> {
    if is_rest(field) {
        let length = match value {
            Value::Str(text) => text.len(),
            Value::Bytes(bytes) => bytes.len(),
            _ => 0,
        };
        return Ok(Format {
            kind: StructType::Chars(length),
            count: 1,
            size: length,
        });
    }
    let type_name = field.get("type").unwrap_or(&Value::None);
    let count = size_count(field, number).map_err(|GameError(error)| error)?;
    struct_format(type_name, count).map_err(|GameError(error)| error)
}

/// Change the value of one struct in the bytes of a packet of the action.
/// The other bytes stay as they are, except the length of a variable length
/// packet when its last text changes size.
pub(crate) fn change_field(
    action: &Value,
    data: &mut Vec<u8>,
    name: &str,
    value: &Value,
) -> Result<(), String> {
    let structs = match action.get("structs") {
        Some(Value::List(structs)) => structs.as_slice(),
        _ => &[],
    };
    let variable = action.get("variable_length").is_some_and(Value::truthy);
    let size = length_size(action.get("length_size"));
    let mut start = if variable { 2 + size } else { 2 };
    for (index, field) in structs.iter().enumerate() {
        let number = index + 1;
        let kind = field.get("type").unwrap_or(&Value::None).py_str();
        if kind.eq_ignore_ascii_case(REPEAT_TYPE) {
            break;
        }
        let end = if is_rest(field) {
            data.len()
        } else {
            start + value_format(field, number, value)?.size
        };
        if field.get("name").is_none_or(|found| found.py_str() != name) {
            start = end;
            continue;
        }

        if start > end || end > data.len() {
            return Err("the packet is too short".to_owned());
        }
        let mut bytes = Vec::new();
        pack_struct(&value_format(field, number, value)?, value, &mut bytes)?;
        data.splice(start..end, bytes);
        if variable {
            write_length(data, size)?;
        }
        return Ok(());
    }
    Err(format!("the packet has no field `{name}`"))
}

/// Pack the value of one struct. A struct with a size above 1 takes a list
/// of that many values, except `chars`, which takes one text.
fn pack_struct(format: &Format, value: &Value, body: &mut Vec<u8>) -> Result<(), String> {
    if let StructType::Chars(size) = format.kind {
        let mut bytes = match value {
            Value::Str(text) => text.as_bytes().to_vec(),
            Value::Bytes(bytes) => bytes.clone(),
            _ => return Err(format!("needs text, not {}", value.py_repr())),
        };
        bytes.resize(size, 0);
        body.extend(bytes);
        return Ok(());
    }

    if format.count == 1 {
        return pack_number(format.kind, value, body);
    }
    match value {
        Value::List(items) if items.len() == format.count => items
            .iter()
            .try_for_each(|item| pack_number(format.kind, item, body)),
        _ => Err(format!(
            "needs a list of {} values, not {}",
            format.count,
            value.py_repr()
        )),
    }
}

/// Pack one number in little endian.
fn pack_number(kind: StructType, value: &Value, body: &mut Vec<u8>) -> Result<(), String> {
    let float = || match value {
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        #[allow(clippy::cast_precision_loss)]
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    };
    let not_a_number = || format!("needs a number, not {}", value.py_repr());

    match kind {
        StructType::Bool => body.push(u8::from(value.truthy())),
        StructType::Half => {
            let number = float().ok_or_else(not_a_number)?;
            let half = half::f16::from_f64(number);
            if half.is_infinite() && number.is_finite() {
                return Err(format!(
                    "{} is too large for a half precision float",
                    value.py_repr()
                ));
            }
            body.extend(half.to_le_bytes());
        }
        StructType::Float => {
            let number = float().ok_or_else(not_a_number)?;
            #[allow(clippy::cast_possible_truncation)]
            let single = number as f32;
            if single.is_infinite() && number.is_finite() {
                return Err(format!("{} is too large for a float", value.py_repr()));
            }
            body.extend(single.to_le_bytes());
        }
        StructType::Double => body.extend(float().ok_or_else(not_a_number)?.to_le_bytes()),
        StructType::Chars(_) => unreachable!("chars are packed as text"),
        _ => {
            let number = match value {
                Value::Bool(b) => i128::from(*b),
                Value::Int(i) => *i,
                _ => return Err(not_a_number()),
            };
            let (minimum, maximum) = integer_range(kind);
            if !(minimum..=maximum).contains(&number) {
                return Err(format!(
                    "needs a number from {minimum} to {maximum}, not {number}"
                ));
            }
            body.extend_from_slice(&number.to_le_bytes()[..kind.size()]);
        }
    }
    Ok(())
}

/// The smallest and the largest number of an integer type.
fn integer_range(kind: StructType) -> (i128, i128) {
    match kind {
        StructType::SignedChar => (i8::MIN.into(), i8::MAX.into()),
        StructType::Short => (i16::MIN.into(), i16::MAX.into()),
        StructType::UnsignedShort => (0, u16::MAX.into()),
        StructType::Int => (i32::MIN.into(), i32::MAX.into()),
        StructType::UnsignedInt => (0, u32::MAX.into()),
        StructType::Long => (i64::MIN.into(), i64::MAX.into()),
        StructType::UnsignedLong => (0, u64::MAX.into()),
        _ => (0, u8::MAX.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml;

    fn game_settings(inject: &str) -> String {
        format!(
            "
Server: {{ip: 127.0.0.1, port: 5122}}
Proxy:
Game:
  node:
    actions:
      0x89: {{structs: [{{name: Target, type: unsigned int}}, {{name: Action, type: unsigned char}}]}}
      0x8c: {{variable_length: true, structs: [{{name: Text, type: chars, size: 3}}]}}
      0x8d: {{variable_length: true, length_size: 4, structs: [{{name: Text, type: chars, size: 3}}]}}
      0x7d:
      0x90: {{structs: [{{name: Points, type: short, size: 2}}]}}
  host:
    actions:
      0x80: {{structs: [{{name: ID, type: unsigned int}}]}}
Inject: {inject}
"
        )
    }

    fn build(inject: &str) -> Result<Vec<Injection>, Vec<String>> {
        build_injections(
            yaml::load(&game_settings(inject))
                .expect("valid YAML")
                .as_map(),
        )
    }

    fn injection(keys: &str, side: Side, data: &[u8]) -> Injection {
        let keys = keys.to_owned();
        let data = data.to_vec();
        Injection { keys, side, data }
    }

    #[test]
    fn without_inject() {
        assert_eq!(
            build_injections(yaml::load("Game: {}").unwrap().as_map()),
            Ok(vec![])
        );
        assert_eq!(build("~"), Ok(vec![]));
    }

    #[test]
    fn packets() {
        let injections = build(
            "
  keys:
    rightctrl+1: {side: node, packet: 0x89, values: [0x0f, 7]}
    rightctrl+2: {side: node, packet: 0x8c, values: ['hi!']}
    rightctrl+5: {side: node, packet: 0x8d, values: ['hi!']}
    rightctrl+3: {side: node, packet: 0x7d}
    rightctrl+4: {side: node, packet: 0x90, values: [[1, -1]]}
    f5: {side: host, raw: 80 00 0f 00 00 00}",
        );
        assert_eq!(
            injections,
            Ok(vec![
                injection("rightctrl+1", Side::Node, b"\x89\x00\x0f\x00\x00\x00\x07"),
                injection("rightctrl+2", Side::Node, b"\x8c\x00\x07\x00hi!"),
                injection("rightctrl+5", Side::Node, b"\x8d\x00\x09\x00\x00\x00hi!"),
                injection("rightctrl+3", Side::Node, b"\x7d\x00"),
                injection("rightctrl+4", Side::Node, b"\x90\x00\x01\x00\xff\xff"),
                injection("f5", Side::Host, b"\x80\x00\x0f\x00\x00\x00"),
            ])
        );
        let shown = injections.unwrap()[0].to_string();
        assert_eq!(shown, "rightctrl+1 -> node 89 00 0f 00 00 00 07");
    }

    #[test]
    fn values_of_every_type() {
        let settings = "
Game:
  node:
    actions:
      0x01:
        variable_length: yes
        structs:
          - {type: char}
          - {type: signed char}
          - {type: bool}
          - {type: unsigned short}
          - {type: long}
          - {type: half precision}
          - {type: float}
          - {type: double}
          - {type: chars, size: 2}
          - {type: chars, size: rest}
Inject:
  keys:
    a: {side: node, packet: 1, values: [65, -1, yes, 0x1234, -2, 1, 0.5, 2, abc, xyz]}";
        let injections = build_injections(yaml::load(settings).unwrap().as_map()).unwrap();
        let mut expected = vec![0x01, 0x00, 36, 0x00, 65, 0xff, 1, 0x34, 0x12];
        expected.extend((-2_i64).to_le_bytes());
        expected.extend([0x00, 0x3c]);
        expected.extend(0.5_f32.to_le_bytes());
        expected.extend(2.0_f64.to_le_bytes());
        expected.extend(b"abxyz");
        assert_eq!(injections[0].data, expected);
    }

    #[test]
    fn problems() {
        let cases = [
            ("[]", "Inject must be a mapping."),
            (
                "{keys: {}}",
                "Inject.keys must be a mapping of key combinations.",
            ),
            (
                "{device: 3, keys: {f5: {side: host, raw: '00'}}}",
                "Inject.device `3` must be a path, for example /dev/input/event3.",
            ),
            (
                "{keys: {a++b: {side: host, raw: '00'}}}",
                "Inject.keys `a++b` must be key names joined with `+`, for example rightctrl+1.",
            ),
            ("{keys: {f5: raw}}", "Inject.keys.f5 must be a mapping."),
            (
                "{keys: {f5: {side: up, raw: '00'}}}",
                "Inject.keys.f5.side `up` must be node or host.",
            ),
            (
                "{keys: {f5: {side: host}}}",
                "Inject.keys.f5 needs `raw` or `packet`, not both.",
            ),
            (
                "{keys: {f5: {side: host, raw: zz}}}",
                "Inject.keys.f5.raw `zz` must be hexadecimal bytes, for example 7e 00.",
            ),
            (
                "{keys: {f5: {side: host, packet: 0x89}}}",
                "Inject.keys.f5.packet `137` is not an action of Game.host.actions.",
            ),
            (
                "{keys: {f5: {side: node, packet: 0x89, values: [1]}}}",
                "Inject.keys.f5.values must be a list with 2 values, one for each struct of the action 0x89.",
            ),
            (
                "{keys: {f5: {side: node, packet: 0x89, values: [-1, 7]}}}",
                "Inject.keys.f5.values [-1, 7] do not fit the structs of the action 0x89: the struct `Target` needs a number from 0 to 4294967295, not -1.",
            ),
            (
                "{keys: {f5: {side: node, packet: 0x90, values: [5]}}}",
                "Inject.keys.f5.values [5] do not fit the structs of the action 0x90: the struct `Points` needs a list of 2 values, not 5.",
            ),
            (
                "{keys: {f5: {side: node, packet: 0x8c, values: [1]}}}",
                "Inject.keys.f5.values [1] do not fit the structs of the action 0x8c: the struct `Text` needs text, not 1.",
            ),
        ];
        for (inject, problem) in cases {
            assert_eq!(build(inject), Err(vec![problem.to_owned()]), "{inject}");
        }
    }

    #[test]
    fn unknown_struct_type() {
        let settings = game_settings("{keys: {f5: {side: host, packet: 0x80, values: [1]}}}")
            .replace("ID, type: unsigned int", "ID, type: word");
        let problems = build_injections(yaml::load(&settings).unwrap().as_map()).unwrap_err();
        assert_eq!(problems, ["The struct type `word` is not known."]);
    }

    #[test]
    fn key_names() {
        let names = |text: &str| parse_keys(&Value::Str(text.to_owned()));
        assert_eq!(
            names("RightCtrl + 1"),
            Ok(vec!["rightctrl".to_owned(), "1".to_owned()])
        );
        assert_eq!(parse_keys(&Value::Int(5)), Ok(vec!["5".to_owned()]));
        assert!(parse_keys(&Value::Bool(true)).is_err());
        assert_eq!(
            key_codes("ctrl"),
            Ok(vec![KeyCode::KEY_LEFTCTRL, KeyCode::KEY_RIGHTCTRL])
        );
        assert_eq!(key_codes("1"), Ok(vec![KeyCode::KEY_1]));
        assert_eq!(key_codes("f5"), Ok(vec![KeyCode::KEY_F5]));
        let error = key_codes("nokey").unwrap_err();
        assert!(error.contains("the key `nokey` is not known"), "{error}");
    }
}
