//! Sniff, parse and inject the packets of a network game, with the protocol
//! of the game described in a YAML file.
//!
//! This crate is the Rust version of the Python package in
//! `src/sniparinject/`. Both live together until the Rust version does the
//! same; the reference corpus in `test/corpus/` checks that the parsers give
//! the same output.

pub mod display;
pub mod game;
pub mod inject;
pub mod keyboard;
pub mod proxy;
pub mod settings;
pub mod sniffer;
pub mod structs;
pub mod tcp_stream;
pub mod validate;
pub mod value;
mod yaml;

pub use display::Output;
pub use game::{complete_length, parse};
pub use settings::Settings;
pub use sniffer::Sniffer;
pub use validate::validate_settings;
pub use value::Value;
