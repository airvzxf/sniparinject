//! Read the keyboards and find the key combinations of the `Inject`
//! settings.
//!
//! The keys are read from the input devices (`/dev/input/event*`), so they
//! work while the game window has the focus, without a desktop shortcut.
//! Reading them needs root or the `input` group.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;

use evdev::{Device, EventType, KeyCode};
use tokio::sync::mpsc::UnboundedSender;

use crate::display::{Console, reason};
use crate::inject::{Injection, key_codes, parse_keys};
use crate::value::Value;

/// The value of a key event when the key goes down.
const KEY_DOWN: i32 = 1;
/// The value of a key event when the key goes up.
const KEY_UP: i32 = 0;

/// One event of an input device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// The type of the event; keys are `EV_KEY` (1).
    pub kind: u16,
    /// The key code.
    pub code: u16,
    /// 1 when the key goes down, 0 when it goes up, 2 on repeat.
    pub value: i32,
}

/// One key combination: the codes of the keys held down and the codes of
/// the last key, the one that sends the packet.
struct Combination {
    held: Vec<Vec<u16>>,
    last: Vec<u16>,
    injection: Injection,
}

/// The key combinations of the injections and the keys held down.
pub struct Combinations {
    combinations: Vec<Combination>,
    pressed: HashSet<u16>,
}

impl Combinations {
    /// Resolve the key names of the injections.
    ///
    /// # Errors
    ///
    /// A key name is not known.
    pub fn new(injections: &[Injection]) -> Result<Self, String> {
        let mut combinations = Vec::with_capacity(injections.len());
        for injection in injections {
            let names = parse_keys(&Value::Str(injection.keys.clone()))?;
            let mut codes = names
                .iter()
                .map(|name| {
                    key_codes(name).map(|keys| keys.into_iter().map(KeyCode::code).collect())
                })
                .collect::<Result<Vec<Vec<u16>>, String>>()?;
            let Some(last) = codes.pop() else {
                return Err(format!("Inject.keys.{}: no key.", injection.keys));
            };
            combinations.push(Combination {
                held: codes,
                last,
                injection: injection.clone(),
            });
        }

        Ok(Self {
            combinations,
            pressed: HashSet::new(),
        })
    }

    /// Track the keys held down and give the injections whose combination
    /// is complete. Only the press of the last key sends the packet, so
    /// holding it down does not repeat it.
    pub fn handle(&mut self, event: KeyEvent) -> Vec<&Injection> {
        if event.kind != EventType::KEY.0 {
            return Vec::new();
        }
        if event.value != KEY_DOWN {
            if event.value == KEY_UP {
                self.pressed.remove(&event.code);
            }
            return Vec::new();
        }

        self.pressed.insert(event.code);
        let pressed = &self.pressed;
        self.combinations
            .iter()
            .filter(|combination| {
                combination.last.contains(&event.code)
                    && combination
                        .held
                        .iter()
                        .all(|codes| codes.iter().any(|code| pressed.contains(code)))
            })
            .map(|combination| &combination.injection)
            .collect()
    }
}

/// Read the device of the settings, or every keyboard, in one thread per
/// device, and send their events. A keyboard that can not be read is
/// reported and does not stop the proxy.
pub fn start(device: Option<&Path>, console: &Console, events: &UnboundedSender<KeyEvent>) {
    let devices = open_devices(device, console);
    if devices.is_empty() {
        return;
    }

    let paths = devices
        .iter()
        .map(|(path, _)| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    console.with(|output| {
        let _ = writeln!(output.stdout, "Inject: reading the keys of {paths}");
    });

    for (path, device) in devices {
        let reader = console.clone();
        let events = events.clone();
        let spawned = thread::Builder::new()
            .name("keyboard".to_owned())
            .spawn(move || read(&path, device, &reader, &events));
        if let Err(error) = spawned {
            console.with(|output| {
                let _ = writeln!(
                    output.stderr,
                    "Inject: can not read the keys: {}",
                    reason(&error)
                );
            });
        }
    }
}

/// Send the events of one device until it is gone or nobody listens.
fn read(path: &Path, mut device: Device, console: &Console, events: &UnboundedSender<KeyEvent>) {
    loop {
        let Ok(fetched) = device.fetch_events() else {
            console.with(|output| {
                let _ = writeln!(
                    output.stderr,
                    "Inject: the device {} is gone.",
                    path.display()
                );
            });
            return;
        };
        for event in fetched {
            let event = KeyEvent {
                kind: event.event_type().0,
                code: event.code(),
                value: event.value(),
            };
            if events.send(event).is_err() {
                return;
            }
        }
    }
}

/// Open the device of the settings, or every device that is a keyboard.
/// Empty after reporting the reason.
fn open_devices(device: Option<&Path>, console: &Console) -> Vec<(PathBuf, Device)> {
    let paths = match device {
        Some(path) => vec![path.to_path_buf()],
        None => event_paths(),
    };

    let mut devices = Vec::new();
    let mut denied = Vec::new();
    for path in paths {
        match Device::open(&path) {
            Ok(opened) => {
                if device.is_some() || is_keyboard(&opened) {
                    devices.push((path, opened));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                denied.push(path.display().to_string());
            }
            Err(error) => console.with(|output| {
                let _ = writeln!(
                    output.stderr,
                    "Inject: can not open {}: {}",
                    path.display(),
                    reason(&error)
                );
            }),
        }
    }

    if devices.is_empty() {
        console.with(|output| {
            let _ = if denied.is_empty() {
                writeln!(output.stderr, "Inject: no keyboard found in /dev/input.")
            } else {
                writeln!(
                    output.stderr,
                    "Inject: no permission to read {}. Run sniparinject as root, or add the user to the `input` group.",
                    denied.join(", ")
                )
            };
        });
    }
    devices
}

/// The input devices, sorted by name.
fn event_paths() -> Vec<PathBuf> {
    let mut paths = std::fs::read_dir("/dev/input")
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("event"))
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    paths.sort();
    paths
}

/// A keyboard has letters and the Enter key; a mouse or a power button do
/// not.
fn is_keyboard(device: &Device) -> bool {
    device
        .supported_keys()
        .is_some_and(|keys| keys.contains(KeyCode::KEY_A) && keys.contains(KeyCode::KEY_ENTER))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::SharedBuffer;
    use crate::inject::Side;

    fn injection(keys: &str) -> Injection {
        Injection {
            keys: keys.to_owned(),
            side: Side::Node,
            data: vec![0x7d, 0x00],
        }
    }

    fn key(kind: u16, code: u16, value: i32) -> KeyEvent {
        KeyEvent { kind, code, value }
    }

    fn fired(combinations: &mut Combinations, event: KeyEvent) -> Vec<String> {
        combinations
            .handle(event)
            .into_iter()
            .map(|injection| injection.keys.clone())
            .collect()
    }

    #[test]
    fn a_combination_fires_on_its_last_key() {
        let mut combinations = Combinations::new(&[injection("rightctrl+1")]).unwrap();
        let none: Vec<String> = Vec::new();
        // KEY_1 is 2, KEY_RIGHTCTRL is 97.
        assert_eq!(fired(&mut combinations, key(1, 2, 1)), none);
        assert_eq!(fired(&mut combinations, key(1, 2, 0)), none);
        assert_eq!(fired(&mut combinations, key(1, 97, 1)), none);
        assert_eq!(fired(&mut combinations, key(1, 2, 1)), ["rightctrl+1"]);
        assert_eq!(fired(&mut combinations, key(1, 2, 2)), none);
        assert_eq!(fired(&mut combinations, key(4, 2, 1)), none);
        assert_eq!(fired(&mut combinations, key(1, 2, 0)), none);
        assert_eq!(fired(&mut combinations, key(1, 97, 0)), none);
        assert_eq!(fired(&mut combinations, key(1, 2, 1)), none);
    }

    #[test]
    fn ctrl_is_either_side() {
        let mut combinations = Combinations::new(&[injection("ctrl+1")]).unwrap();
        // KEY_LEFTCTRL is 29.
        combinations.handle(key(1, 29, 1));
        assert_eq!(fired(&mut combinations, key(1, 2, 1)), ["ctrl+1"]);
    }

    #[test]
    fn a_missing_device_is_reported() {
        let stderr = SharedBuffer::default();
        let console = Console::new(io::sink(), stderr.clone());
        let devices = open_devices(Some(Path::new("/nonexistent/event0")), &console);
        assert!(devices.is_empty());
        assert_eq!(
            stderr.text(),
            "Inject: can not open /nonexistent/event0: No such file or directory\n\
             Inject: no keyboard found in /dev/input.\n"
        );
    }
}
