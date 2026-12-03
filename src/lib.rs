//! Sniff, parse and inject the packets of a network game, with the protocol
//! of the game described in a YAML file.
//!
//! It replaces the Python package that ended with 1.6.0. The reference corpus
//! in `tests/corpus/`, recorded with the Python version, checks that the
//! parser still gives the same output, character by character.

pub mod control;
pub mod display;
pub mod filter;
pub mod game;
pub mod inject;
pub mod json;
pub mod keyboard;
pub mod packet;
pub mod proxy;
pub mod rules;
pub mod settings;
pub mod sniffer;
pub mod structs;
pub mod tcp_stream;
pub mod text;
pub mod validate;
pub mod value;
mod yaml;

pub use display::Output;
pub use filter::{Filter, Verdict};
pub use game::{complete_length, parse, parse_packets, print_parsed};
pub use packet::{Content, Event, Field, Item, Packet, ParseError, Parsed, UnknownPacket};
pub use settings::Settings;
pub use sniffer::Sniffer;
pub use validate::validate_settings;
pub use value::Value;
