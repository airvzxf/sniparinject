//! Let other programs drive the proxy through the `Proxy.control` socket,
//! TCP or Unix: each client sends one JSON command per line to inject a
//! packet, and gets every packet that goes through the proxy as one JSON
//! line, with the format of the JSON file of the `Display` settings.
//!
//! ```text
//! > {"side": "node", "packet": 125, "values": []}
//! > {"side": "host", "raw": "7d 00"}
//! < {"time":"2026-12-02 10:00:00.000","type":"packet","side":"node","id":125,…,"injected":true}
//! ```
//!
//! A command that can not be read is answered with a line of `"type":
//! "rejected"`, its `message` and the `command`, and is reported on the
//! error output.

use std::fmt;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;

use serde_json::{Value as Json, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::broadcast::{self, error::RecvError};

use crate::display::{Console, now, reason};
use crate::inject::{Side, pack, parse_raw};
use crate::json::{error_line, event_line};
use crate::packet::{Event, ParseError};
use crate::proxy::{Hook, Injector, Payload, Seen};
use crate::settings::{LiveSettings, Settings};
use crate::value::{Map, Value};

/// The JSON lines that wait for a slow client; it misses the older ones.
const BACKLOG: usize = 1024;

/// Where the proxy takes the commands, from `Proxy.control`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAddress {
    /// A TCP address and port.
    Tcp(String, u16),
    /// The path of a Unix socket.
    Unix(PathBuf),
}

impl fmt::Display for ControlAddress {
    /// `127.0.0.1:7777` or `unix:/run/sniparinject.sock`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(host, port) => write!(f, "{host}:{port}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// The socket of the control, listening.
pub(crate) enum ControlListener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

/// A client of the control.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

impl ControlListener {
    /// Listen on the address. A Unix socket left by an earlier run is
    /// replaced; any other file at its path is an error.
    pub(crate) async fn bind(address: &ControlAddress) -> Result<Self, String> {
        let fail = |error: &io::Error| {
            format!(
                "Proxy: can not listen for the control on {address}: {}",
                reason(error)
            )
        };
        match address {
            ControlAddress::Tcp(host, port) => TcpListener::bind((host.as_str(), *port))
                .await
                .map(Self::Tcp)
                .map_err(|error| fail(&error)),
            ControlAddress::Unix(path) => {
                if std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_socket())
                {
                    std::fs::remove_file(path).map_err(|error| fail(&error))?;
                }
                UnixListener::bind(path)
                    .map(Self::Unix)
                    .map_err(|error| fail(&error))
            }
        }
    }

    async fn accept(&self) -> io::Result<Box<dyn Stream>> {
        Ok(match self {
            Self::Tcp(listener) => Box::new(listener.accept().await?.0),
            Self::Unix(listener) => Box::new(listener.accept().await?.0),
        })
    }
}

/// The hook that sends the packets to the clients of the control, as JSON
/// lines. As in the JSON file, the packets hidden by `display_message` are
/// left out.
pub(crate) struct Broadcast(pub(crate) broadcast::Sender<String>);

impl Broadcast {
    pub(crate) fn new() -> Self {
        Self(broadcast::channel(BACKLOG).0)
    }
}

impl Hook for Broadcast {
    fn on_event(&mut self, event: &Event, seen: &Seen) {
        if event.display() && self.0.receiver_count() > 0 {
            let _ = self.0.send(event_line(event, &now(), seen.injected));
        }
    }

    fn on_error(&mut self, error: &ParseError, seen: &Seen) {
        if self.0.receiver_count() > 0 {
            let _ = self.0.send(error_line(error, &now(), seen.injected));
        }
    }
}

/// Accept the clients of the control forever. Their packets go out through
/// the injector.
pub(crate) async fn serve(
    listener: ControlListener,
    injector: Injector,
    events: broadcast::Sender<String>,
    settings: Settings,
    console: Console,
) {
    loop {
        match listener.accept().await {
            Ok(stream) => {
                tokio::spawn(client(
                    stream,
                    injector.clone(),
                    events.subscribe(),
                    settings.clone(),
                    console.clone(),
                ));
            }
            Err(error) => console.with(|output| {
                let _ = writeln!(
                    output.stderr,
                    "Proxy: can not accept a control client: {}",
                    reason(&error)
                );
            }),
        }
    }
}

/// Read the commands of a client and write the packets to it, until it
/// leaves. A client that ends its commands still gets the packets.
async fn client(
    stream: Box<dyn Stream>,
    injector: Injector,
    mut events: broadcast::Receiver<String>,
    settings: Settings,
    console: Console,
) {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();
    let mut settings = LiveSettings::new(settings);
    let mut reading = true;
    loop {
        let line = tokio::select! {
            line = lines.next_line(), if reading => match line {
                Ok(Some(line)) if line.trim().is_empty() => continue,
                Ok(Some(line)) => match command(settings.current().root().as_map(), &line) {
                    Ok((side, data)) => {
                        if injector.send(side, Payload::Raw(data)).is_err() {
                            return;
                        }
                        continue;
                    }
                    Err(message) => {
                        console.with(|output| {
                            let _ = writeln!(output.stderr, "Control: {message}");
                        });
                        json!({
                            "time": now(),
                            "type": "rejected",
                            "message": message,
                            "command": line,
                        })
                        .to_string()
                    }
                },
                Ok(None) | Err(_) => {
                    reading = false;
                    continue;
                }
            },
            event = events.recv() => match event {
                Ok(line) => line,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            },
        };
        if writer
            .write_all(format!("{line}\n").as_bytes())
            .await
            .is_err()
        {
            return;
        }
    }
}

/// Read a command: where the packet goes and its bytes, from `raw` or from
/// the `packet` and `values` of an action of the settings.
fn command(settings: &Map, line: &str) -> Result<(Side, Vec<u8>), String> {
    let json: Json = serde_json::from_str(line)
        .map_err(|error| format!("Command `{line}` is not valid JSON: {error}."))?;
    let Value::Map(command) = from_json(&json) else {
        return Err(format!("Command `{line}` must be a JSON object."));
    };

    let side_value = command.get_str("side");
    let Some(side) = Side::from_value(side_value) else {
        let side = side_value.unwrap_or(&Value::None);
        return Err(format!("Command.side `{side}` must be node or host."));
    };
    let data = match (command.get_str("raw"), command.get_str("packet")) {
        (Some(raw), None) => parse_raw("Command", raw)?,
        (None, Some(id)) => pack(settings, "Command", side, id, command.get_str("values"))?,
        _ => return Err("Command needs `raw` or `packet`, not both.".to_owned()),
    };
    Ok((side, data))
}

/// A JSON value as a value of the settings.
fn from_json(json: &Json) -> Value {
    match json {
        Json::Null => Value::None,
        Json::Bool(flag) => Value::Bool(*flag),
        Json::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from))
            .map_or_else(
                || Value::Float(number.as_f64().unwrap_or(f64::NAN)),
                Value::Int,
            ),
        Json::String(text) => Value::Str(text.clone()),
        Json::Array(items) => Value::List(items.iter().map(from_json).collect()),
        Json::Object(object) => {
            let mut map = Map::default();
            for (key, value) in object {
                map.insert(Value::Str(key.clone()), from_json(value));
            }
            Value::Map(map)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GAME: &str = "\
Game:
  node:
    actions:
      0x7d:
        title: Scenario change
  host:
    actions:
      0x80:
        title: NPC Monster Check
        structs:
          - name: ID
            type: unsigned int
";

    fn read(line: &str) -> Result<(Side, Vec<u8>), String> {
        let settings = crate::yaml::load(GAME).unwrap();
        command(settings.as_map(), line)
    }

    #[test]
    fn commands() {
        assert_eq!(
            read(r#"{"side": "node", "raw": "7d 00"}"#),
            Ok((Side::Node, vec![0x7d, 0x00]))
        );
        assert_eq!(
            read(r#"{"side": "host", "packet": 128, "values": [15]}"#),
            Ok((Side::Host, vec![0x80, 0x00, 0x0f, 0x00, 0x00, 0x00]))
        );
        assert_eq!(
            read(r#"{"side": "node", "packet": 125}"#),
            Ok((Side::Node, vec![0x7d, 0x00]))
        );
    }

    #[test]
    fn wrong_commands() {
        for (line, error) in [
            ("7d 00", "Command `7d 00` is not valid JSON: "),
            ("[1]", "Command `[1]` must be a JSON object."),
            (
                r#"{"raw": "7d"}"#,
                "Command.side `None` must be node or host.",
            ),
            (
                r#"{"side": "node"}"#,
                "Command needs `raw` or `packet`, not both.",
            ),
            (
                r#"{"side": "node", "raw": "zz"}"#,
                "Command.raw `zz` must be hexadecimal bytes, for example 7e 00.",
            ),
            (
                r#"{"side": "host", "packet": 153}"#,
                "Command.packet `153` is not an action of Game.host.actions.",
            ),
            (
                r#"{"side": "host", "packet": 128, "values": [-1]}"#,
                "Command.values [-1] do not fit the structs of the action 0x80: ",
            ),
        ] {
            let message = read(line).expect_err(line);
            assert!(message.starts_with(error), "{line}: {message}");
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(
            ControlAddress::Tcp("127.0.0.1".into(), 7777).to_string(),
            "127.0.0.1:7777"
        );
        assert_eq!(
            ControlAddress::Unix("/run/s.sock".into()).to_string(),
            "unix:/run/s.sock"
        );
    }
}
