//! Decide what happens to each packet before the proxy sends it on: a
//! [`Filter`] of a Rust program, or a rule with `drop` or `change`, can hold
//! it back or replace it.

use std::sync::{Arc, Mutex, PoisonError};

use crate::game::parse_packets;
use crate::packet::{Event, Packet};
use crate::proxy::Seen;
use crate::rules::Engine;
use crate::settings::Settings;

/// What the proxy does with a packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Send it as it is.
    Forward,
    /// Do not send it.
    Drop,
    /// Send these bytes in its place.
    Replace(Vec<u8>),
}

/// Sees each packet before the proxy sends it on, and decides about it.
///
/// With a filter, the proxy holds each packet until all its bytes arrive.
/// The packets whose id is not in the settings, or that can not be parsed,
/// go through without asking, and the injected packets too. The game waits
/// for the answer: return quickly.
///
/// ```no_run
/// use sniparinject::packet::Packet;
/// use sniparinject::proxy::{Proxy, Seen};
/// use sniparinject::{Filter, Settings, Verdict};
///
/// struct Quiet;
///
/// impl Filter for Quiet {
///     fn filter(&mut self, packet: &Packet, _data: &[u8], _seen: &Seen) -> Verdict {
///         if packet.from_host && packet.id == 0x8d {
///             Verdict::Drop
///         } else {
///             Verdict::Forward
///         }
///     }
/// }
///
/// # fn main() -> Result<(), String> {
/// let mut proxy = Proxy::new(Settings::load("game.yaml")?)?;
/// proxy.add_filter(Quiet);
/// proxy.run()
/// # }
/// ```
pub trait Filter: Send {
    /// Decide about a packet, with all its bytes in `data`.
    fn filter(&mut self, packet: &Packet, data: &[u8], seen: &Seen) -> Verdict;
}

/// The filters of a proxy: the rules first, which see the packets as they
/// were sent, and then the filters of the program.
#[derive(Default)]
pub(crate) struct Filters {
    pub(crate) rules: Option<Arc<Mutex<Engine>>>,
    pub(crate) program: Mutex<Vec<Box<dyn Filter>>>,
}

impl Filters {
    /// Whether a filter can decide about the packet that starts with the
    /// data, so it must wait until it is complete.
    pub(crate) fn hold(&self, from_host: bool, data: &[u8]) -> bool {
        let program = self.program.lock().unwrap_or_else(PoisonError::into_inner);
        !program.is_empty()
            || self.rules.as_ref().is_some_and(|rules| {
                rules
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .holds(from_host, data)
            })
    }

    /// Ask the filters about one complete packet.
    pub(crate) fn decide(
        &self,
        settings: &Settings,
        from_host: bool,
        data: &[u8],
        seen: &Seen,
    ) -> Verdict {
        if !self.hold(from_host, data) {
            return Verdict::Forward;
        }
        let Some(mut packet) = read_packet(settings, from_host, data) else {
            return Verdict::Forward;
        };

        let mut changed: Option<Vec<u8>> = None;
        if let Some(rules) = &self.rules {
            let verdict = rules
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .filter(&packet, data);
            match verdict {
                Verdict::Forward => {}
                Verdict::Drop => return Verdict::Drop,
                Verdict::Replace(new) => changed = Some(new),
            }
        }
        let mut program = self.program.lock().unwrap_or_else(PoisonError::into_inner);
        for filter in program.iter_mut() {
            if let Some(new) = &changed {
                match read_packet(settings, from_host, new) {
                    Some(new) => packet = new,
                    None => break,
                }
            }
            match filter.filter(&packet, changed.as_deref().unwrap_or(data), seen) {
                Verdict::Forward => {}
                Verdict::Drop => return Verdict::Drop,
                Verdict::Replace(new) => changed = Some(new),
            }
        }
        changed.map_or(Verdict::Forward, Verdict::Replace)
    }
}

/// The packet, when the data is exactly one that the settings describe.
fn read_packet(settings: &Settings, from_host: bool, data: &[u8]) -> Option<Packet> {
    let mut parsed = parse_packets(settings, from_host, data);
    match (parsed.events.pop(), parsed.events.is_empty(), parsed.error) {
        (Some(Event::Packet(packet)), true, None) => Some(packet),
        _ => None,
    }
}
