# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [3.0.0] - 2026-12-05

### Changed

- **Breaking:** `packet::Packet::length` is an `Option<u32>`, so it can hold
  the length of the bigger packets.

### Added

- The `length_size: 4` option of a `variable_length` action reads and writes a
  length of four bytes, for packets of more than 65535 bytes.

- The README says that the project is for educational purposes.
- The README says that it only works with connections that are not encrypted.
- The README links the repository with the settings and the bot of ManaPlus.

### Fixed

- The README shows the preview of the terminal recording again.
- The proxy uses the changed settings for the control clients and the game
  connections that start after the change, not the settings of its start.

## [2.3.1] - 2026-12-03

### Fixed

- The README and the man page match the program: the base `Game` structure
  passes `--check`, the outputs of the examples are the real ones, and the man
  page starts the command instead of the Python class.

## [2.3.0] - 2026-12-02

### Added

- The `Rules` settings answer the game without a program: when a packet with
  some values goes through the proxy, or every some seconds, a rule injects
  packets or prints a message. The packets can carry values of the packet that
  matched, as `'{ID}'`. The rules are read again when the settings file
  changes.
- The proxy can drop or change the packets on their way: with `drop` or
  `change` in a rule, or with a `Filter` that a Rust program adds with
  `Proxy::add_filter`. The `json_file` marks the packets that did not go
  through as they were with `"dropped": true`.
- The `Proxy.control` clients can add and remove rules. The rules of a client
  end when it leaves.

## [2.2.0] - 2026-12-02

### Added

- The proxy takes packets to inject from a Rust program: `Proxy::injector`
  gives an `Injector` that sends raw bytes or an action with its values,
  packed with the settings of the moment, to the newest connection.
- The proxy writes the packets it injects to `Display.json_file`, marked
  with `"injected": true`.
- The proxy shows the packets to hooks: a Rust program adds a `Hook` with
  `Proxy::add_hook` and gets every event and parse error of both sides, the
  injected packets too, after they are forwarded. `Proxy::run` serves as the
  `proxy` command does, with the hooks.
- Other programs, in any language, drive the proxy through `Proxy.control`, a
  TCP address or `unix:` and a socket path. Each client sends one JSON command
  per line, with the keys of an `Inject` key, to inject a packet into the
  newest connection, and gets every packet that goes through the proxy as a
  line of the `json_file` format. A command that can't be read is answered
  with a `rejected` line. The proxy and `--check` warn when the control
  listens outside this computer.
- `print_parsed()` shows the result of `parse_packets()` as `parse()` does.

## [2.1.0] - 2026-12-02

### Added

- The library reads the packets as structured events: `parse_packets()`
  gives each packet with its id, title, length and the values of its structs,
  both as read from the bytes and as the settings show them. The console text
  is built from these events, and its output does not change.
- `Display.json_file` appends every packet to a file as one JSON object per
  line (JSON Lines), with its fields, their raw values and their printed
  values, so other programs can follow the game.

## [2.0.0] - 2026-12-01

### Changed

- SniParInject is a Rust program. The settings files, the command line and
  the output stay the same; the reference corpus of 691 parser cases that the
  Python version recorded checks it.
- The release executable is static (musl, with libpcap inside), so it no
  longer depends on the glibc of the system.
- The releases publish the crate on crates.io instead of the package on PyPI.

### Removed

- The Python package and its development scripts.

## [1.6.0] - 2026-12-01

### Deprecated

- This is the last release of the Python package on PyPI. From 2.0.0
  SniParInject is written in Rust and is published on crates.io and as a
  static executable in the GitHub releases, with the same settings files.

### Changed

- The parser errors have their own messages, for example `The structs need
  50 bytes, but the data has 12 bytes.`, instead of the text of the Python
  exception, and the `Location:` line is gone. A struct is named by its
  `name` or its number, and an invalid `Display` pattern no longer adds the
  detail of the regular expression module.

### Fixed

- A struct with `size: N` on a type that is not `chars` showed `list index out
  of range`. It now shows its N values separated by commas.

## [1.5.0] - 2026-11-29

### Added

- `type: repeat` for the last struct of a `variable_length` action, with
  `size: rest` and its own `structs`: they are one item of a list, and the
  items repeat until the end of the body. The output shows the number of
  items and each one after `#1`, `#2`... The settings check refuses it
  without `size: rest` or its `structs`, and inside another `repeat` (#60).

## [1.4.0] - 2026-11-29

### Added

- `size: rest` for the last `chars` struct of a `variable_length` action: it
  takes the bytes left in the body, so a text of any length can be printed
  with `output: type: text`. The settings check refuses it on another type,
  without `variable_length` or before the last struct (#58).

## [1.3.0] - 2026-11-29

### Added

- Proxy mode: with a `Proxy` section (`listen`, by default
  `127.0.0.1:15122`) SniParInject listens for the game client, forwards each
  connection to the server and parses the packets of both directions. The
  settings check needs `Server.ip`, `Server.port` and the `tcp` protocol
  for it. The man page and the README show how to redirect the game to the
  proxy with iptables (#55).
- Inject: with an `Inject` section the proxy reads the keyboard (`evdev`,
  every keyboard or `device`) and each key combination of `keys` sends a
  packet to the server (`side: node`) or to the client (`side: host`). The
  packet is `raw` hexadecimal bytes, or an action id `packet` with its
  `values` packed with the action structs. It goes between two game packets,
  so the real traffic is never split. Without permission to read the keys
  the proxy keeps running. New dependency: `evdev`. Each injected packet,
  or the missing connection for it, is also written to `Display.log_file`
  (#56).

### Changed

- Every line of `Display.log_file` starts with the local date and time in
  milliseconds (`2026-11-29 09:46:21.123 <-- Being name | ...`), so the log
  can be matched with other recordings of the same session (#56).

## [1.2.0] - 2026-11-28

### Added

- The man page `sniparinject-settings(5)` describes every key of the settings
  file. The package installs it in `share/man/man5`, and CI checks it with
  groff and a test that compares it with the struct types and the settings
  keys (#50).
- `Display` settings: `include` and `exclude` regular expressions choose
  which packet lines are printed, and `log_file` keeps every line in a file
  to search it later. They are read again when the settings file changes (#51).
- The `sniparinject SETTINGS` command (also `python -m sniparinject`), with
  `--version`. It prints the errors without a traceback and returns 1, or 130
  on Ctrl+C (#53).
- A stand-alone ELF64 executable for Linux x86-64, built with PyInstaller.
  CI builds and runs it on a capture file, and the release workflow attaches
  it, with its SHA-256 checksum, to the GitHub release (#53).

### Fixed

- README: the examples write the raw data in little-endian, the order the
  parser reads (`0x7d` is `\x7d\x00`), and `type: int` with `size: 8` is
  `8i`, not `4i` (#52).

## [1.1.0] - 2026-11-28

### Added

- Check the settings file when the sniffer starts and list every problem:
  missing `Server` or `Game`, unknown struct type, bad size, text packet
  ids, outputs and references that are not mappings (#47).
- `GameError` and `SettingsError` exceptions. Both are a `RuntimeError`, so
  code that catches `RuntimeError` keeps working (#47).
- CI: mypy, Ruff and Bandit checks, and a release workflow that publishes
  to PyPI with Trusted Publishing (#48).

### Changed

- Parse errors are reported with `logging` (stderr) instead of `print`, so
  they don't mix with the packet lines on stdout (#47).
- Only a fixed list of parse errors is caught, not every `Exception` (#47).
- CI tests Python 3.11, 3.12, 3.13 and 3.14 (latest patch of each) (#48).

### Fixed

- The `double` struct type is 8 bytes, not 6 (#47).

## [1.0.3] - 2026-11-28

### Fixed

- Parse the game packets of a buffer in a loop instead of recursion, which
  raised `RecursionError` for about a thousand packets in one buffer (#45).
- `Server.port` is converted to a number; a port that is not a number or
  not between 1 and 65535 fails at start (#45).
- `display_message`: a missing key shows the messages, any false value
  (`No`, `false`, `0`) hides them (#45).
- Read `settings.yml` with `yaml.safe_load` (#45).
- Forget the TCP stream of a direction after a FIN or RST, unless segments
  still wait for a gap (#45).

## [1.0.2] - 2026-11-27

### Fixed

- A SYN starts a new TCP stream for its direction, so a new connection on
  the same addresses and ports doesn't lose its data (#43).

## [1.0.1] - 2026-11-27

### Fixed

- Keep out-of-order TCP segments until the gap fills, so a late segment no
  longer loses its game packets (#41).

## [1.0.0] - 2026-11-27

- First stable release.

[Unreleased]: https://github.com/airvzxf/sniparinject/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/airvzxf/sniparinject/compare/v2.3.1...v3.0.0
[2.3.1]: https://github.com/airvzxf/sniparinject/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/airvzxf/sniparinject/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/airvzxf/sniparinject/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/airvzxf/sniparinject/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/airvzxf/sniparinject/compare/v1.6.0...v2.0.0
[1.6.0]: https://github.com/airvzxf/sniparinject/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/airvzxf/sniparinject/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/airvzxf/sniparinject/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/airvzxf/sniparinject/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/airvzxf/sniparinject/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/airvzxf/sniparinject/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/airvzxf/sniparinject/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/airvzxf/sniparinject/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/airvzxf/sniparinject/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/airvzxf/sniparinject/releases/tag/v1.0.0
