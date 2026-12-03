//! The JSON lines of the packets, for programs that read the game traffic.
//!
//! Each event of the parser becomes one JSON object on one line, with the
//! local date and time of the parse.

use serde_json::{Map as JsonMap, Number, Value as Json, json};

use crate::packet::{Content, Event, Field, ParseError};
use crate::value::{Value, hex};

/// The JSON line of an event, without the end of line. An injected packet,
/// sent by the proxy, has `"injected": true` at the end.
#[must_use]
pub fn event_line(event: &Event, time: &str, injected: bool) -> String {
    marked_line(event, time, injected, false)
}

/// The JSON line of an event. A packet that the proxy did not send on as it
/// was has `"dropped": true` at the end.
pub(crate) fn marked_line(event: &Event, time: &str, injected: bool, dropped: bool) -> String {
    let mut object = match event {
        Event::Packet(packet) => {
            let mut object = JsonMap::new();
            object.insert("time".into(), json!(time));
            object.insert("type".into(), json!("packet"));
            object.insert("side".into(), json!(side(packet.from_host)));
            object.insert("id".into(), json!(packet.id));
            object.insert("title".into(), json!(packet.title));
            if let Some(length) = packet.length {
                object.insert("length".into(), json!(length));
            }
            object.insert("fields".into(), fields_json(&packet.fields));
            if !packet.data.is_empty() {
                object.insert("data".into(), json!(hex(&packet.data)));
            }
            Json::Object(object)
        }
        Event::Unknown(unknown) => json!({
            "time": time,
            "type": "unknown",
            "side": side(unknown.from_host),
            "id": unknown.id,
            "data": hex(&unknown.data),
            "raw": hex(&unknown.raw),
        }),
    };
    if dropped && let Json::Object(map) = &mut object {
        map.insert("dropped".into(), json!(true));
    }
    finish(object, injected)
}

/// The JSON line of a parse error, without the end of line. The error of
/// an injected packet has `"injected": true` at the end.
#[must_use]
pub fn error_line(error: &ParseError, time: &str, injected: bool) -> String {
    let object = json!({
        "time": time,
        "type": "error",
        "side": side(error.from_host),
        "message": error.message,
        "raw": hex(&error.raw),
        "rest": hex(&error.rest),
    });
    finish(object, injected)
}

fn finish(mut object: Json, injected: bool) -> String {
    if injected && let Json::Object(map) = &mut object {
        map.insert("injected".into(), json!(true));
    }
    object.to_string()
}

fn side(from_host: bool) -> &'static str {
    if from_host { "host" } else { "node" }
}

fn fields_json(fields: &[Field]) -> Json {
    fields
        .iter()
        .map(|field| {
            let mut object = JsonMap::new();
            object.insert("name".into(), json!(field.name));
            match &field.content {
                Content::Values(items) => {
                    let raw = items.iter().map(|item| value_json(&item.raw)).collect();
                    let value = items.iter().map(|item| value_json(&item.value)).collect();
                    object.insert("raw".into(), Json::Array(raw));
                    object.insert("value".into(), Json::Array(value));
                }
                Content::Repeat(rows) => {
                    let items = rows.iter().map(|row| fields_json(row)).collect();
                    object.insert("items".into(), Json::Array(items));
                }
            }
            Json::Object(object)
        })
        .collect()
}

/// A value as JSON: bytes as hexadecimal text, the keys of a mapping as text.
fn value_json(value: &Value) -> Json {
    match value {
        Value::None => Json::Null,
        Value::Bool(flag) => Json::Bool(*flag),
        Value::Int(number) => i64::try_from(*number)
            .map(Json::from)
            .or_else(|_| u64::try_from(*number).map(Json::from))
            .unwrap_or_else(|_| Json::String(number.to_string())),
        Value::Float(number) => Number::from_f64(*number).map_or(Json::Null, Json::Number),
        Value::Str(text) => Json::String(text.clone()),
        Value::Bytes(bytes) => Json::String(hex(bytes)),
        Value::List(items) => items.iter().map(value_json).collect(),
        Value::Map(map) => Json::Object(
            map.iter()
                .map(|(key, value)| (key.py_str(), value_json(value)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{Item, Packet, UnknownPacket};

    fn item(raw: Value, value: Value) -> Item {
        Item { raw, value }
    }

    #[test]
    fn a_packet_is_one_json_object() {
        let packet = Packet {
            from_host: true,
            id: 0x7f,
            title: "Items".into(),
            length: Some(10),
            fields: vec![
                Field {
                    name: Some("Kind".into()),
                    content: Content::Values(vec![item(Value::Int(1), Value::Str("Sword".into()))]),
                },
                Field {
                    name: None,
                    content: Content::Repeat(vec![vec![Field {
                        name: Some("Name".into()),
                        content: Content::Values(vec![item(
                            Value::Bytes(b"ab\0".to_vec()),
                            Value::Str("ab".into()),
                        )]),
                    }]]),
                },
            ],
            data: vec![7],
            display: true,
        };
        let line = event_line(&Event::Packet(packet), "now", false);
        assert!(line.starts_with(r#"{"time":"now","type":"packet","side":"host","id":127,"#));
        assert_eq!(
            serde_json::from_str::<Json>(&line).unwrap(),
            json!({
                "time": "now", "type": "packet", "side": "host", "id": 127,
                "title": "Items", "length": 10, "data": "07",
                "fields": [
                    {"name": "Kind", "raw": [1], "value": ["Sword"]},
                    {"name": null, "items": [[{"name": "Name", "raw": ["616200"], "value": ["ab"]}]]},
                ],
            })
        );
    }

    #[test]
    fn unknown_packets_and_errors_keep_their_bytes() {
        let unknown = Event::Unknown(UnknownPacket {
            from_host: false,
            id: 5,
            data: vec![1],
            raw: vec![5, 0, 1],
            display: true,
        });
        assert_eq!(
            event_line(&unknown, "t", false),
            r#"{"time":"t","type":"unknown","side":"node","id":5,"data":"01","raw":"050001"}"#
        );

        let error = ParseError {
            from_host: true,
            message: "Bad.".into(),
            raw: vec![1, 0],
            rest: vec![],
        };
        assert_eq!(
            error_line(&error, "t", false),
            r#"{"time":"t","type":"error","side":"host","message":"Bad.","raw":"0100","rest":""}"#
        );
        assert_eq!(
            error_line(&error, "t", true),
            r#"{"time":"t","type":"error","side":"host","message":"Bad.","raw":"0100","rest":"","injected":true}"#
        );
        assert_eq!(
            event_line(&unknown, "t", true),
            r#"{"time":"t","type":"unknown","side":"node","id":5,"data":"01","raw":"050001","injected":true}"#
        );
    }

    #[test]
    fn values_keep_their_type() {
        assert_eq!(value_json(&Value::Int(-3)), json!(-3));
        assert_eq!(
            value_json(&Value::Int(i128::MAX)),
            json!(i128::MAX.to_string())
        );
        assert_eq!(value_json(&Value::Float(f64::NAN)), Json::Null);
        assert_eq!(value_json(&Value::Float(0.5)), json!(0.5));
        assert_eq!(
            value_json(&Value::List(vec![Value::Bool(true), Value::None])),
            json!([true, null])
        );
    }
}
