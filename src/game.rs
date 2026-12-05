//! Parse the game data with the actions of the settings.

use crate::display::{Output, show, write_json};
use crate::packet::{Content, Event, Field, Item, Packet, ParseError, Parsed, UnknownPacket};
use crate::settings::Settings;
use crate::structs::{REPEAT_TYPE, REST_SIZE, StructType};
use crate::text::{error_lines, packet_line, unknown_lines};
use crate::value::{EMPTY_MAP, Map, Value, hex, int_hex};

/// The bytes of the length of a variable length packet, without the
/// `length_size` option.
pub(crate) const DEFAULT_LENGTH_SIZE: usize = 2;

/// The values that the `length_size` option of an action can take.
pub(crate) const LENGTH_SIZES: [usize; 2] = [2, 4];

/// The bytes of the length of a variable length packet of the action: its
/// `length_size` option, or two bytes.
pub(crate) fn length_size(option: Option<&Value>) -> usize {
    match option {
        Some(Value::Int(4)) => 4,
        _ => DEFAULT_LENGTH_SIZE,
    }
}

/// Read a little endian length of two or four bytes.
fn read_length(bytes: &[u8]) -> u32 {
    match *bytes {
        [low, high] => u16::from_le_bytes([low, high]).into(),
        [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

/// The game data or its settings can not be parsed. The text is the message.
#[derive(Debug)]
pub(crate) struct GameError(pub(crate) String);

type Result<T> = std::result::Result<T, GameError>;

fn error<T>(message: impl Into<String>) -> Result<T> {
    Err(GameError(message.into()))
}

/// How to read one struct: its type, how many values, and its size.
pub(crate) struct Format {
    pub(crate) kind: StructType,
    pub(crate) count: usize,
    pub(crate) size: usize,
}

/// Parse the game data and show one line for each packet.
///
/// `is_host` tells that the host sent the data. The data can hold several
/// packets. An error stops the parse and is written to the error output
/// with the data.
pub fn parse(settings: &Settings, is_host: bool, data: &[u8], output: &mut Output<'_>) {
    print_parsed(settings, &parse_packets(settings, is_host, data), output);
}

/// Show the packets of a parse as [`parse`] does: one line for each packet,
/// the error on the error output, and the events in the JSON file.
pub fn print_parsed(settings: &Settings, parsed: &Parsed, output: &mut Output<'_>) {
    show_parsed(settings, parsed, output);
    write_json(settings, parsed, false, output);
}

/// Show the packets of a parse on the console only.
pub(crate) fn show_parsed(settings: &Settings, parsed: &Parsed, output: &mut Output<'_>) {
    for event in parsed.events.iter().filter(|event| event.display()) {
        let message = match event {
            Event::Packet(packet) => packet_line(packet),
            Event::Unknown(unknown) => unknown_lines(unknown),
        };
        show(settings, &message, output);
    }
    if let Some(error) = &parsed.error {
        let _ = writeln!(output.stderr, "{}", error_lines(error));
    }
}

/// Read the packets of the game data as structured events.
///
/// `is_host` tells that the host sent the data. The data can hold several
/// packets. An error stops the parse: the result has the packets before it.
#[must_use]
pub fn parse_packets(settings: &Settings, is_host: bool, data: &[u8]) -> Parsed {
    let mut game = Game::new(settings, is_host, data);
    let mut events = Vec::new();
    let error = game
        .parse_packets(&mut events)
        .err()
        .map(|GameError(message)| ParseError {
            from_host: is_host,
            message,
            raw: data.to_vec(),
            rest: game.rest.to_vec(),
        });
    Parsed { events, error }
}

/// Measure how many bytes at the start of the data are complete packets.
///
/// The size of each packet comes from its action: the id plus its structs,
/// or the length after the id when it is a variable length packet. The
/// bytes after the last complete packet wait for the next TCP segment. An
/// unknown id, or settings that can not give a size, take all the data, so
/// the parser shows it as before.
#[must_use]
pub fn complete_length(settings: &Settings, is_host: bool, data: &[u8]) -> usize {
    packet_sizes(settings, is_host, data).iter().sum()
}

/// The size of each complete packet at the start of the data, as
/// [`complete_length`] measures them.
pub(crate) fn packet_sizes(settings: &Settings, is_host: bool, data: &[u8]) -> Vec<usize> {
    let mut game = Game::new(settings, is_host, data);
    let Ok(side) = game.side_settings() else {
        return vec![data.len()];
    };
    let actions = truthy_map(side.get_str("actions"));

    let mut sizes = Vec::new();
    let mut offset = 0;
    while data.len() - offset >= 2 {
        let packet_id = u16::from_le_bytes([data[offset], data[offset + 1]]);
        let packet_size = actions
            .get(&Value::Int(packet_id.into()))
            .and_then(|action| game.packet_size(truthy_map(Some(action)), offset));
        let Some(packet_size) = packet_size else {
            sizes.push(data.len() - offset);
            return sizes;
        };
        if offset + packet_size > data.len() {
            break;
        }
        offset += packet_size;
        sizes.push(packet_size);
    }

    sizes
}

/// A mapping of the settings, or an empty one when it is missing or false.
fn truthy_map(value: Option<&Value>) -> &Map {
    value.map_or(&EMPTY_MAP, Value::as_map)
}

/// The list of structs of an action or of a `repeat` struct.
fn struct_list(value: Option<&Value>) -> &[Value] {
    match value {
        Some(Value::List(items)) => items,
        _ => &[],
    }
}

fn bytes_text(size: usize) -> String {
    if size == 1 {
        "1 byte".to_owned()
    } else {
        format!("{size} bytes")
    }
}

/// The `name` of a struct, if it has one.
fn field_name(field: &Value) -> Option<String> {
    field
        .get("name")
        .filter(|name| name.truthy())
        .map(Value::py_str)
}

fn is_repeat(field: &Value) -> bool {
    matches!(field.get("type"), Some(Value::Str(name)) if name.to_lowercase() == REPEAT_TYPE)
}

pub(crate) fn is_rest(field: &Value) -> bool {
    matches!(field.get("size"), Some(Value::Str(size)) if size == REST_SIZE)
}

/// Name a struct in an error message: its name, or its number.
pub(crate) fn struct_label(field: &Value, number: usize) -> String {
    match field.get("name").filter(|name| name.truthy()) {
        Some(name) => format!("`{name}`"),
        None => format!("number {number}"),
    }
}

/// The number of a `size` setting, as Python's `int()` reads it.
pub(crate) fn size_count(field: &Value, number: usize) -> Result<i128> {
    let size = field.get("size").unwrap_or(&Value::None);
    let count = match size {
        _ if !size.truthy() => Some(0),
        Value::Bool(_) => Some(1),
        Value::Int(count) => Some(*count),
        #[allow(clippy::cast_possible_truncation)]
        Value::Float(count) if count.is_finite() => Some(count.trunc() as i128),
        Value::Str(text) => text.trim().replace('_', "").parse().ok(),
        _ => None,
    };
    match count {
        Some(count) => Ok(count),
        None => error(format!(
            "The size `{size}` of the struct {} is not a number.",
            struct_label(field, number)
        )),
    }
}

/// The struct type of a `type` setting, and how many values it reads.
pub(crate) fn struct_format(type_name: &Value, count: i128) -> Result<Format> {
    let kind = match type_name {
        Value::Str(name) => StructType::from_name(name),
        _ => None,
    };
    let Some(kind) = kind else {
        return error(format!("The struct type `{type_name}` is not known."));
    };

    let count = usize::try_from(count).unwrap_or(0).max(1);
    Ok(match kind {
        StructType::Chars(_) => Format {
            kind: StructType::Chars(count),
            count: 1,
            size: count,
        },
        _ => Format {
            kind,
            count,
            size: kind.size().saturating_mul(count),
        },
    })
}

/// Add zeros to the left until the text has the given width, after the
/// sign, as Python's `str.zfill()`.
fn zfill(text: &str, width: i128) -> String {
    let length = text.chars().count();
    let Ok(width) = usize::try_from(width) else {
        return text.to_owned();
    };
    if length >= width {
        return text.to_owned();
    }

    let zeros = "0".repeat(width - length);
    match text.chars().next() {
        Some(sign @ ('+' | '-')) => format!("{sign}{zeros}{}", &text[1..]),
        _ => format!("{zeros}{text}"),
    }
}

/// Add zeros to the left until the text has the given width. For a
/// hexadecimal value the zeros go after the `0x` prefix.
fn zero_fill(value: &Value, width: i128) -> Value {
    let text = value.py_str();
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text.as_str()),
    };
    Value::Str(match digits.strip_prefix("0x") {
        Some(rest) => format!(
            "{sign}0x{}",
            zfill(rest, width - i128::from(!sign.is_empty()) - 2)
        ),
        None => zfill(&text, width),
    })
}

/// The whole number of an `output` option, or 0.
fn output_number(output: &Map, key: &str) -> i128 {
    match output.get_str(key) {
        Some(Value::Int(number)) => *number,
        Some(Value::Bool(flag)) => i128::from(*flag),
        _ => 0,
    }
}

/// Pad the text with spaces to the given width, on the right or the left.
fn pad(value: &Value, width: i128, left: bool) -> Value {
    let text = value.py_str();
    let length = text.chars().count();
    let width = usize::try_from(width).unwrap_or(0);
    if length >= width {
        return Value::Str(text);
    }
    let spaces = " ".repeat(width - length);
    Value::Str(if left {
        format!("{spaces}{text}")
    } else {
        format!("{text}{spaces}")
    })
}

/// Apply the `type` option of `output`: `hex` or `text`.
fn output_type(output: &Map, value: Value) -> Result<Value> {
    let Some(Value::Str(name)) = output.get_str("type") else {
        return Ok(value);
    };
    match (name.to_lowercase().as_str(), &value) {
        ("hex", Value::Bytes(bytes)) => Ok(Value::Str(hex(bytes))),
        ("hex", Value::Int(number)) => Ok(Value::Str(int_hex(*number))),
        ("hex", Value::Bool(flag)) => Ok(Value::Str(int_hex(i128::from(*flag)))),
        ("hex", _) => error(format!(
            "The output type `hex` needs a whole number, not `{value}`."
        )),
        ("text", Value::Bytes(bytes)) => {
            let end = bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(bytes.len());
            Ok(Value::Str(
                String::from_utf8_lossy(&bytes[..end]).into_owned(),
            ))
        }
        _ => Ok(value),
    }
}

/// Read the values of one struct from its bytes.
fn unpack(format: &Format, data: &[u8]) -> Vec<Value> {
    if let StructType::Chars(size) = format.kind {
        return vec![Value::Bytes(data[..size].to_vec())];
    }

    data.chunks_exact(format.kind.size())
        .take(format.count)
        .map(|bytes| format.kind.read(bytes))
        .collect()
}

struct Game<'a> {
    settings: &'a Settings,
    is_host: bool,
    raw: &'a [u8],
    rest: &'a [u8],
    display_message: bool,
}

impl<'a> Game<'a> {
    fn new(settings: &'a Settings, is_host: bool, data: &'a [u8]) -> Self {
        Self {
            settings,
            is_host,
            raw: data,
            rest: data,
            display_message: true,
        }
    }

    fn request(&self) -> &'static str {
        if self.is_host { "host" } else { "node" }
    }

    /// The settings of the side that sent the data, `host` or `node`.
    fn side_settings(&mut self) -> Result<&'a Map> {
        let game = match self.settings.section("Game") {
            Some(Value::Map(game)) if !game.is_empty() => game,
            _ => return error("The Game settings are missing."),
        };
        let side = truthy_map(game.get_str(self.request()));
        self.display_message = side
            .get_str("display_message")
            .is_none_or(|value| match value {
                Value::None => true,
                other => other.truthy(),
            });

        Ok(side)
    }

    fn need_data(&self, what: &str, size: usize) -> Result<()> {
        if self.rest.len() < size {
            return error(format!(
                "{what} {}, but the data has {}.",
                bytes_text(size),
                bytes_text(self.rest.len())
            ));
        }
        Ok(())
    }

    fn take(&mut self, size: usize) -> &'a [u8] {
        let (data, rest) = self.rest.split_at(size.min(self.rest.len()));
        self.rest = rest;
        data
    }

    fn parse_packets(&mut self, events: &mut Vec<Event>) -> Result<()> {
        loop {
            let side = self.side_settings()?;
            self.need_data("The packet id needs", 2)?;
            let id_bytes = self.take(2);
            let packet_id = u16::from_le_bytes([id_bytes[0], id_bytes[1]]);
            let actions = truthy_map(side.get_str("actions"));

            let Some(action) = actions.get(&Value::Int(packet_id.into())) else {
                events.push(Event::Unknown(UnknownPacket {
                    from_host: self.is_host,
                    id: packet_id,
                    data: self.rest.to_vec(),
                    raw: self.raw.to_vec(),
                    display: self.display_message,
                }));
                return Ok(());
            };

            let action = truthy_map(Some(action));
            let mut packet = self.execute_action(packet_id, action)?;
            let action_display = action
                .get_str("display_message")
                .filter(|value| !matches!(value, Value::None));
            packet.display = match action_display {
                None => self.display_message,
                Some(value) => value.truthy(),
            };
            events.push(Event::Packet(packet));

            if self.rest.is_empty() {
                return Ok(());
            }
        }
    }

    fn execute_action(&mut self, id: u16, action: &'a Map) -> Result<Packet> {
        if action.is_empty() {
            return error("The action is empty.");
        }

        let title = action
            .get_str("title")
            .filter(|title| title.truthy())
            .map(Value::py_str);
        let mut packet = Packet {
            from_host: self.is_host,
            id,
            title: title.unwrap_or_default(),
            length: None,
            fields: Vec::new(),
            data: Vec::new(),
            display: true,
        };

        let mut next_packets = None;
        if action.get_str("variable_length").is_some_and(Value::truthy) {
            let size = length_size(action.get_str("length_size"));
            let (length, next) = self.split_variable_length(size)?;
            packet.length = Some(length);
            next_packets = Some(next);
        }

        let structs = struct_list(action.get_str("structs"));
        if !structs.is_empty() {
            packet.fields = self.convert_structs(structs)?;
        }

        if let Some(next_packets) = next_packets {
            packet.data = self.rest.to_vec();
            self.rest = next_packets;
        }

        Ok(packet)
    }

    /// Read the length of a variable length packet, of `size` bytes, and
    /// keep only its body. It returns the length and the next packets.
    fn split_variable_length(&mut self, size: usize) -> Result<(u32, &'a [u8])> {
        if self.rest.len() < size {
            return error("The variable length packet has no length.");
        }

        let length = read_length(self.take(size));
        let header = 2 + size;
        let body_size = usize::try_from(length)
            .ok()
            .and_then(|length| length.checked_sub(header))
            .filter(|body| *body <= self.rest.len());
        let Some(body_size) = body_size else {
            return error(format!(
                "The packet length ({length}) does not match the data ({} bytes).",
                self.rest.len() + header
            ));
        };

        let (body, next_packets) = self.rest.split_at(body_size);
        self.rest = body;

        Ok((length, next_packets))
    }

    /// The format of each struct. A struct with `size: rest` takes the bytes
    /// left after the structs before it.
    fn struct_formats(&self, structs: &[Value]) -> Result<Vec<Format>> {
        let mut formats = Vec::with_capacity(structs.len());
        let mut size = 0_usize;
        for (index, field) in structs.iter().enumerate() {
            let number = index + 1;
            let Some(type_name) = field.get("type").filter(|name| name.truthy()) else {
                return error(format!(
                    "The struct {} has no type.",
                    struct_label(field, number)
                ));
            };

            let format = if is_rest(field) {
                let rest_size = self.rest.len().saturating_sub(size);
                Format {
                    kind: StructType::Chars(rest_size),
                    count: 1,
                    size: rest_size,
                }
            } else {
                struct_format(type_name, size_count(field, number)?)?
            };
            size = size.saturating_add(format.size);
            formats.push(format);
        }

        Ok(formats)
    }

    fn packet_size(&self, action: &Map, offset: usize) -> Option<usize> {
        if action.get_str("variable_length").is_some_and(Value::truthy) {
            let header = 2 + length_size(action.get_str("length_size"));
            if self.raw.len() - offset < header {
                return Some(header);
            }
            let size = usize::try_from(read_length(&self.raw[offset + 2..offset + header])).ok()?;
            return (size >= header).then_some(size);
        }

        let formats = self
            .struct_formats(struct_list(action.get_str("structs")))
            .ok()?;
        Some(
            formats
                .iter()
                .fold(2_usize, |total, format| total.saturating_add(format.size)),
        )
    }

    /// Read the values of the structs. The last struct can be a `repeat`
    /// struct, whose structs are read until the end of the body.
    fn convert_structs(&mut self, structs: &'a [Value]) -> Result<Vec<Field>> {
        let (structs, repeat) = match structs.split_last() {
            Some((last, others)) if is_repeat(last) => (others, Some(last)),
            _ => (structs, None),
        };

        let formats = self.struct_formats(structs)?;
        let structs_size = formats
            .iter()
            .fold(0_usize, |total, format| total.saturating_add(format.size));
        self.need_data("The structs need", structs_size)?;
        let data = self.take(structs_size);

        let mut fields = Vec::with_capacity(structs.len() + 1);
        let mut offset = 0;
        for (field, format) in structs.iter().zip(&formats) {
            let values = unpack(format, &data[offset..]);
            offset += format.size;
            let items = values
                .into_iter()
                .map(|raw| {
                    let value = self.format_value(field, raw.clone())?;
                    Ok(Item { raw, value })
                })
                .collect::<Result<Vec<_>>>()?;
            fields.push(Field {
                name: field_name(field),
                content: Content::Values(items),
            });
        }

        if let Some(repeat) = repeat {
            fields.push(self.convert_repeat(repeat, structs.len() + 1)?);
        }

        Ok(fields)
    }

    fn convert_repeat(&mut self, repeat: &'a Value, number: usize) -> Result<Field> {
        let label = struct_label(repeat, number);
        let items = struct_list(repeat.get("structs"));
        if items.is_empty() {
            return error(format!("The repeat struct {label} has no structs."));
        }

        let item_size = self
            .struct_formats(items)?
            .iter()
            .fold(0_usize, |total, format| total.saturating_add(format.size));
        if item_size < 1 {
            return error(format!(
                "The structs of the repeat struct {label} have no size."
            ));
        }
        let count = self.rest.len() / item_size;

        let rows = (0..count)
            .map(|_| self.convert_structs(items))
            .collect::<Result<Vec<_>>>()?;
        Ok(Field {
            name: field_name(repeat),
            content: Content::Repeat(rows),
        })
    }

    /// Apply the `reference` and the `output` options of the struct to a value.
    #[allow(clippy::unused_self)]
    fn format_value(&self, field: &Value, value: Value) -> Result<Value> {
        let mut output = field
            .get("output")
            .filter(|output| output.truthy())
            .map(Value::as_map);
        let reference = field
            .get("reference")
            .filter(|reference| reference.truthy());
        let mut value = value;
        if let Some(found) = reference.and_then(|reference| reference.as_map().get(&value)) {
            value = found.clone();
            output = None;
        }

        let Some(output) = output else {
            return Ok(value);
        };
        value = output_type(output, value)?;
        let width = output_number(output, "zero_fill");
        if width > 0 {
            value = zero_fill(&value, width);
        }
        if output.get_str("auto_zero_fill").is_some_and(Value::truthy) {
            let type_name = field.get("type").filter(|name| name.truthy()).cloned();
            let format = struct_format(&type_name.unwrap_or(Value::Str(String::new())), 1)?;
            let width = i128::try_from(format.size * 2 + 2).unwrap_or(i128::MAX);
            value = zero_fill(&value, width);
        }
        let width = output_number(output, "fill");
        if width > 0 {
            value = pad(&value, width, false);
        }
        let width = output_number(output, "fill_left");
        if width > 0 {
            value = pad(&value, width, true);
        }

        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeros_go_after_the_sign_and_the_prefix() {
        assert_eq!(zero_fill(&Value::Int(-5), 4).py_str(), "-005");
        assert_eq!(zero_fill(&Value::Str("0x1f".into()), 6).py_str(), "0x001f");
        assert_eq!(zero_fill(&Value::Str("-0x1f".into()), 6).py_str(), "-0x01f");
        assert_eq!(zero_fill(&Value::Str("abc".into()), 2).py_str(), "abc");
    }

    const SETTINGS: &str = "
Game:
  host:
    actions:
      0x0001:
        title: Items
        variable_length: Yes
        structs:
          - name: Kind
            type: unsigned char
            reference:
              1: Sword
          - name: Item
            type: repeat
            size: rest
            structs:
              - name: Amount
                type: unsigned short
                output:
                  type: hex
  node:
    display_message: No
";

    fn settings() -> Settings {
        Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(SETTINGS).unwrap(),
        )
    }

    #[test]
    fn packets_are_structured_events() {
        let parsed = parse_packets(&settings(), true, &[1, 0, 10, 0, 1, 2, 0, 3, 0, 7, 0, 0]);
        assert!(parsed.error.is_none());
        let [Event::Packet(packet), Event::Unknown(unknown)] = parsed.events.as_slice() else {
            panic!("a packet and an unknown packet: {:?}", parsed.events);
        };
        assert_eq!((packet.id, packet.title.as_str()), (1, "Items"));
        assert_eq!(
            (packet.length, packet.data.as_slice()),
            (Some(10), &[7][..])
        );
        assert!(packet.from_host && packet.display);

        let [kind, item] = packet.fields.as_slice() else {
            panic!("two fields: {:?}", packet.fields);
        };
        let Content::Values(items) = &kind.content else {
            panic!("the values of `Kind`");
        };
        assert_eq!(kind.name.as_deref(), Some("Kind"));
        assert_eq!(
            (items[0].raw.py_str(), items[0].value.py_str()),
            ("1".into(), "Sword".into())
        );
        let Content::Repeat(rows) = &item.content else {
            panic!("the rows of `Item`");
        };
        let amounts: Vec<(String, String)> = rows
            .iter()
            .map(|row| match &row[0].content {
                Content::Values(items) => (items[0].raw.py_str(), items[0].value.py_str()),
                Content::Repeat(_) => panic!("a value"),
            })
            .collect();
        assert_eq!(
            amounts,
            [("2".into(), "0x2".into()), ("3".into(), "0x3".into())]
        );

        assert_eq!(unknown.id, 0);
        assert!(unknown.data.is_empty() && unknown.display);
    }

    #[test]
    fn hidden_packets_are_events_too() {
        let parsed = parse_packets(&settings(), false, &[5, 0, 1]);
        let [Event::Unknown(unknown)] = parsed.events.as_slice() else {
            panic!("an unknown packet: {:?}", parsed.events);
        };
        assert_eq!((unknown.id, unknown.data.as_slice()), (5, &[1][..]));
        assert!(!unknown.display && !unknown.from_host);
    }

    #[test]
    fn a_length_of_four_bytes_passes_64_kib() {
        let settings = Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(
                "Game: {host: {actions: {0x0102: {title: Big, variable_length: Yes, length_size: 4}}}}",
            )
            .unwrap(),
        );
        let total = 70_000_usize;
        let mut data = vec![2, 1];
        data.extend(u32::try_from(total).unwrap().to_le_bytes());
        data.resize(total, 7);

        assert_eq!(complete_length(&settings, true, &data[..total - 1]), 0);
        assert_eq!(complete_length(&settings, true, &data), total);
        let parsed = parse_packets(&settings, true, &data);
        assert!(parsed.error.is_none());
        let [Event::Packet(packet)] = parsed.events.as_slice() else {
            panic!("one packet: {:?}", parsed.events);
        };
        assert_eq!(packet.length, Some(70_000));
        assert_eq!(packet.data.len(), total - 6);
    }

    #[test]
    fn an_error_keeps_the_packets_before_it() {
        let parsed = parse_packets(&settings(), true, &[1, 0, 5, 0, 1, 1, 0, 2, 0, 9]);
        let error = parsed.error.expect("an error");
        assert_eq!(parsed.events.len(), 1);
        assert!(error.from_host);
        assert_eq!(error.rest, [9]);
        assert_eq!(
            error.message,
            "The packet length (2) does not match the data (5 bytes)."
        );
    }

    #[test]
    fn the_json_file_gets_one_line_per_event() {
        let path =
            std::env::temp_dir().join(format!("sniparinject-json-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let text = format!("{SETTINGS}Display:\n  json_file: {}\n", path.display());
        let settings = Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(&text).unwrap(),
        );
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut output = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };

        parse(
            &settings,
            true,
            &[1, 0, 5, 0, 1, 1, 0, 2, 0, 9],
            &mut output,
        );
        parse(&settings, false, &[5, 0], &mut output);

        let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let _ = std::fs::remove_file(&path);
        let kinds: Vec<&str> = lines
            .iter()
            .map(|line| line["type"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["packet", "error"]);
        assert_eq!(lines[0]["fields"][0]["value"][0], "Sword");
        assert_eq!(lines[1]["rest"], "09");
        assert!(String::from_utf8(stdout).unwrap().contains("Items"));
    }

    #[test]
    fn padding_counts_characters() {
        assert_eq!(pad(&Value::Str("é".into()), 3, false).py_str(), "é  ");
        assert_eq!(pad(&Value::Int(7), 3, true).py_str(), "  7");
    }
}
