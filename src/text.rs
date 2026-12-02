//! The text lines of the console for the packets, with terminal colors.

use std::fmt::Write as _;

use crate::packet::{Content, Field, Packet, ParseError, UnknownPacket};
use crate::value::{hex, int_hex};

/// The style of a piece of a packet line.
#[derive(Clone, Copy)]
enum Style {
    Title,
    Normal,
    Bold,
    Light,
}

/// The pieces of a packet line, with the background of the side that sent it.
struct Line {
    from_host: bool,
    text: String,
}

impl Line {
    fn new(from_host: bool) -> Self {
        Self {
            from_host,
            text: String::new(),
        }
    }

    fn push(&mut self, text: &str, style: Style) {
        let code = match style {
            Style::Title => "00;93;",
            Style::Normal => "00;30;",
            Style::Bold => "00;37;",
            Style::Light => "00;96;",
        };
        let background = if self.from_host { "44" } else { "100" };
        let _ = write!(self.text, "\x1b[{code}{background}m{text}\x1b[0m");
    }

    fn separator(&mut self) {
        self.push(" |", Style::Normal);
    }

    fn fields(&mut self, fields: &[Field]) {
        for field in fields {
            if let Some(name) = &field.name {
                self.push(&format!(" {name}"), Style::Bold);
            }
            match &field.content {
                Content::Values(items) => {
                    let texts: Vec<String> = items.iter().map(|item| item.value.py_str()).collect();
                    self.push(&format!(" {}", texts.join(", ")), Style::Light);
                    self.separator();
                }
                Content::Repeat(rows) => {
                    self.push(&format!(" {}", rows.len()), Style::Light);
                    self.separator();
                    for (number, row) in rows.iter().enumerate() {
                        self.push(&format!(" #{}", number + 1), Style::Bold);
                        self.fields(row);
                    }
                }
            }
        }
    }
}

fn side(from_host: bool) -> &'static str {
    if from_host { "HOST" } else { "NODE" }
}

/// The line of a packet: its direction and title, then its values.
#[must_use]
pub fn packet_line(packet: &Packet) -> String {
    let direction = if packet.from_host { "<--" } else { "-->" };
    let mut line = Line::new(packet.from_host);
    line.push(&format!("{direction} {}", packet.title), Style::Title);
    line.separator();

    if let Some(length) = packet.length {
        line.push(" Length", Style::Bold);
        line.push(&format!(" {length}"), Style::Light);
        line.separator();
    }
    line.fields(&packet.fields);
    if !packet.data.is_empty() {
        line.push(" Data", Style::Bold);
        line.push(&format!(" {}", hex(&packet.data)), Style::Light);
        line.separator();
    }

    line.text
}

/// The lines of a packet without an action: its id and its bytes.
#[must_use]
pub fn unknown_lines(unknown: &UnknownPacket) -> String {
    format!(
        "{} | ID {} | {}\n     |-> {}",
        side(unknown.from_host),
        int_hex(unknown.id.into()),
        hex(&unknown.data),
        hex(&unknown.raw)
    )
}

/// The lines of an error: the message, all the data, and the data left.
#[must_use]
pub fn error_lines(error: &ParseError) -> String {
    format!(
        "{}\n{}\n{}\n",
        error_style(&format!(
            "Error {}: {}",
            side(error.from_host),
            error.message
        )),
        error_style(&format!("Data: {}", hex(&error.raw))),
        error_style(&format!("Data Error: {}", hex(&error.rest))),
    )
}

fn error_style(text: &str) -> String {
    format!("\x1b[00;37;41m{text}\x1b[0m")
}
