//! The packets the parser reads from the game data, as structured events.
//!
//! The parser gives these values and nothing else: the text lines of the
//! console come from [`crate::text`], and other outputs can read the same
//! events.

use crate::value::Value;

/// What the parser found in the game data, in the order of the data.
#[derive(Clone, Debug)]
pub enum Event {
    /// A packet whose id has an action in the settings.
    Packet(Packet),
    /// A packet whose id has no action: the parse stops there.
    Unknown(UnknownPacket),
}

impl Event {
    /// Whether the `display_message` settings let the event be shown.
    #[must_use]
    pub fn display(&self) -> bool {
        match self {
            Event::Packet(packet) => packet.display,
            Event::Unknown(unknown) => unknown.display,
        }
    }
}

/// A packet read with the action of its id.
#[derive(Clone, Debug)]
pub struct Packet {
    /// The host sent the packet; otherwise the node did.
    pub from_host: bool,
    /// The packet id: the first two bytes, little endian.
    pub id: u16,
    /// The `title` of the action, or an empty text.
    pub title: String,
    /// The length after the id, when the action has `variable_length`: two
    /// bytes, or four with `length_size: 4`.
    pub length: Option<u32>,
    /// The values of the structs of the action, in order.
    pub fields: Vec<Field>,
    /// The bytes of a variable length packet that no struct read.
    pub data: Vec<u8>,
    /// Whether the `display_message` settings let the packet be shown.
    pub display: bool,
}

/// The values of one struct of an action.
#[derive(Clone, Debug)]
pub struct Field {
    /// The `name` of the struct, if it has one.
    pub name: Option<String>,
    /// What the struct read.
    pub content: Content,
}

/// What a struct read: its values, or the items of a `repeat` struct.
#[derive(Clone, Debug)]
pub enum Content {
    /// The values of a struct: one, or `size` of them.
    Values(Vec<Item>),
    /// The items of a `repeat` struct, each with the values of its structs.
    Repeat(Vec<Vec<Field>>),
}

/// One value of a struct.
#[derive(Clone, Debug)]
pub struct Item {
    /// The value read from the bytes.
    pub raw: Value,
    /// The value after the `reference` and the `output` options.
    pub value: Value,
}

/// A packet whose id has no action in the settings.
#[derive(Clone, Debug)]
pub struct UnknownPacket {
    /// The host sent the packet; otherwise the node did.
    pub from_host: bool,
    /// The packet id: the first two bytes, little endian.
    pub id: u16,
    /// The bytes after the id, to the end of the data.
    pub data: Vec<u8>,
    /// All the bytes that the parse received.
    pub raw: Vec<u8>,
    /// Whether the `display_message` settings let the packet be shown.
    pub display: bool,
}

/// The game data or its settings could not be parsed.
#[derive(Clone, Debug)]
pub struct ParseError {
    /// The host sent the data; otherwise the node did.
    pub from_host: bool,
    /// What went wrong.
    pub message: String,
    /// All the bytes that the parse received.
    pub raw: Vec<u8>,
    /// The bytes that were left when the parse stopped.
    pub rest: Vec<u8>,
}

/// The result of a parse: the events before the error, if there is one.
#[derive(Clone, Debug, Default)]
pub struct Parsed {
    /// The packets read, in order.
    pub events: Vec<Event>,
    /// Why the parse stopped before the end of the data.
    pub error: Option<ParseError>,
}
