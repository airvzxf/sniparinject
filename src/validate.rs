//! Check that the settings have the shape the sniffer, the proxy and the
//! parser need.
//!
//! All the problems are collected, so one run shows every mistake in the
//! file. Unknown keys are allowed, for example YAML anchors.

use std::net::IpAddr;
use std::path::PathBuf;

use fancy_regex::Regex;

use crate::control::ControlAddress;
use crate::game::LENGTH_SIZES;
use crate::inject::{build_injections, key_codes, parse_keys};
use crate::rules::build_rules;
use crate::structs::{REPEAT_TYPE, REST_SIZE, StructType};
use crate::value::{EMPTY_MAP, Map, Value};

/// The protocols of `Server.protocol`.
const PROTOCOLS: [&str; 2] = ["tcp", "udp"];

/// The keys of `output` that are a number of characters.
const OUTPUT_SIZES: [&str; 3] = ["zero_fill", "fill", "fill_left"];

/// Where the proxy listens when `Proxy.listen` is missing.
pub const DEFAULT_LISTEN: (&str, u16) = ("127.0.0.1", 15122);

/// Check the settings read from the YAML file.
///
/// # Errors
///
/// The settings have one or more problems; the message lists all of them.
pub fn validate_settings(settings: &Value) -> Result<(), String> {
    let Value::Map(settings) = settings else {
        return Err("The settings must be a mapping.".to_owned());
    };

    let mut problems = Vec::new();
    check_mapping(settings, "Network", &mut problems, false, "");
    let display = check_mapping(settings, "Display", &mut problems, false, "");
    check_display(display, &mut problems);
    let server = check_mapping(settings, "Server", &mut problems, true, "");
    if let Some(protocol) = server.get_str("protocol")
        && !matches!(protocol, Value::None)
        && !PROTOCOLS.contains(&protocol.py_str().to_lowercase().as_str())
    {
        problems.push(format!(
            "Server.protocol `{protocol}` is not one of {}.",
            PROTOCOLS.join(", ")
        ));
    }

    check_proxy(settings, server, &mut problems);
    check_inject(settings, &mut problems);
    check_rules(settings, &mut problems);
    let game = check_mapping(settings, "Game", &mut problems, true, "");
    let has_side = |side: &str| game.get_str(side).is_some_and(Value::truthy);
    if settings.get_str("Game").is_some() && !has_side("host") && !has_side("node") {
        problems.push("Game needs the `host` or the `node` settings.".to_owned());
    }
    for request in ["host", "node"] {
        let side = check_mapping(game, request, &mut problems, false, "Game");
        let path = format!("Game.{request}");
        let actions = check_mapping(side, "actions", &mut problems, false, &path);
        for (packet_id, action) in actions.iter() {
            let name = format!("{path}.actions.{packet_id}");
            check_action(&name, packet_id, action, &mut problems);
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "The settings are not valid:\n  - {}",
            problems.join("\n  - ")
        ))
    }
}

/// Read the address where the proxy listens: `address:port`, `:port`, a
/// port number, or nothing. The address is `127.0.0.1` when it is missing,
/// and nothing gives `127.0.0.1:15122`.
///
/// # Errors
///
/// The value is not an address and a port from 1 to 65535.
pub fn parse_listen(listen: Option<&Value>) -> Result<(String, u16), String> {
    match listen {
        None | Some(Value::None) => Ok((DEFAULT_LISTEN.0.to_owned(), DEFAULT_LISTEN.1)),
        Some(listen) => parse_address("Proxy.listen", listen),
    }
}

/// Read where the proxy takes the commands of other programs:
/// `address:port`, `:port` or a port number for TCP, with `127.0.0.1` when
/// the address is missing, or `unix:` and the path of a Unix socket.
/// Nothing means no control.
///
/// # Errors
///
/// The value is neither an address and a port nor `unix:` and a path.
pub fn parse_control(control: Option<&Value>) -> Result<Option<ControlAddress>, String> {
    let control = match control {
        None | Some(Value::None) => return Ok(None),
        Some(control) => control,
    };
    if let Value::Str(text) = control
        && let Some(path) = text.strip_prefix("unix:")
    {
        if path.trim().is_empty() {
            return Err(format!(
                "Proxy.control `{control}` needs the path of the socket after `unix:`."
            ));
        }
        return Ok(Some(ControlAddress::Unix(PathBuf::from(path))));
    }
    let (host, port) = parse_address("Proxy.control", control).map_err(|_| {
        format!(
            "Proxy.control `{control}` must be `address:port` with a port from 1 to 65535, or `unix:` and a path."
        )
    })?;
    Ok(Some(ControlAddress::Tcp(host, port)))
}

/// The warning about the `Proxy.control` of the settings, if it takes
/// commands from other computers: whoever reaches it can inject packets.
#[must_use]
pub fn control_warning(settings: &Value) -> Option<String> {
    let control = settings
        .as_map()
        .get_str("Proxy")?
        .as_map()
        .get_str("control");
    match parse_control(control) {
        Ok(Some(ControlAddress::Tcp(host, port))) if !is_loopback(&host) => Some(format!(
            "Warning: Proxy.control listens on {host}:{port}, outside this computer: \
             anyone who reaches it can inject packets."
        )),
        _ => None,
    }
}

/// The address only takes connections from this computer.
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Read `address:port`, `:port` or a port number. The address is
/// `127.0.0.1` when it is missing.
fn parse_address(key: &str, value: &Value) -> Result<(String, u16), String> {
    let error = || format!("{key} `{value}` must be `address:port` with a port from 1 to 65535.");
    if matches!(value, Value::Bool(_)) {
        return Err(error());
    }

    let text = value.py_str();
    let (host, port) = text.rsplit_once(':').unwrap_or(("", &text));
    let port = port.trim();
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return Err(error());
    }
    let port = match port.parse::<u16>() {
        Ok(port) if port >= 1 => port,
        _ => return Err(error()),
    };
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let host = if host.is_empty() {
        DEFAULT_LISTEN.0
    } else {
        host
    };

    Ok((host.to_owned(), port))
}

/// Check the `Proxy` settings. The proxy forwards the connections to the
/// server, so it needs its address and port, and it only works with TCP.
fn check_proxy(settings: &Map, server: &Map, problems: &mut Vec<String>) {
    let proxy = match settings.get_str("Proxy") {
        None => return,
        Some(Value::None) => &EMPTY_MAP,
        Some(Value::Map(proxy)) => proxy,
        Some(_) => {
            problems.push("Proxy must be a mapping.".to_owned());
            return;
        }
    };

    if let Err(error) = parse_listen(proxy.get_str("listen")) {
        problems.push(error);
    }
    if let Err(error) = parse_control(proxy.get_str("control")) {
        problems.push(error);
    }
    for key in ["ip", "port"] {
        if !server.get_str(key).is_some_and(Value::truthy) {
            problems.push(format!(
                "Proxy needs Server.{key}, the server it connects to."
            ));
        }
    }
    let protocol = server
        .get_str("protocol")
        .filter(|protocol| protocol.truthy())
        .map_or_else(|| "tcp".to_owned(), Value::py_str);
    if protocol.to_lowercase() != "tcp" {
        problems.push("Proxy only works with Server.protocol `tcp`.".to_owned());
    }
}

/// Check the `Inject` settings. The packets are sent through the proxy, so
/// they need the `Proxy` settings; each packet must be possible to build and
/// each key name must be known.
fn check_inject(settings: &Map, problems: &mut Vec<String>) {
    let Some(inject) = settings.get_str("Inject") else {
        return;
    };

    if settings.get_str("Proxy").is_none() {
        problems
            .push("Inject needs the Proxy settings, the packets are sent through it.".to_owned());
    }
    if let Err(found) = build_injections(settings) {
        problems.extend(found);
    }
    for (combination, _) in inject
        .as_map()
        .get_str("keys")
        .map_or(&EMPTY_MAP, Value::as_map)
        .iter()
    {
        for name in parse_keys(combination).unwrap_or_default() {
            if let Err(problem) = key_codes(&name) {
                if !problems.contains(&problem) {
                    problems.push(problem);
                }
            }
        }
    }
}

/// Check the `Rules` settings, which also work through the proxy.
fn check_rules(settings: &Map, problems: &mut Vec<String>) {
    if settings.get_str("Rules").is_none() {
        return;
    }
    if settings.get_str("Proxy").is_none() {
        problems.push("Rules needs the Proxy settings, the rules run in it.".to_owned());
    }
    if let Err(found) = build_rules(settings) {
        problems.extend(found);
    }
}

fn check_display(display: &Map, problems: &mut Vec<String>) {
    for key in ["include", "exclude"] {
        let patterns = match display.get_str(key) {
            None | Some(Value::None) => continue,
            Some(Value::List(patterns)) => patterns.as_slice(),
            Some(pattern) => std::slice::from_ref(pattern),
        };
        for pattern in patterns {
            let Value::Str(text) = pattern else {
                problems.push(format!("Display.{key} `{pattern}` must be text."));
                continue;
            };
            if let Err(error) = Regex::new(text) {
                problems.push(format!(
                    "Display.{key} `{text}` is not a valid regular expression: {error}."
                ));
            }
        }
    }

    for key in ["log_file", "json_file"] {
        if let Some(file) = display.get_str(key)
            && !matches!(file, Value::None | Value::Str(_))
        {
            problems.push(format!("Display.{key} `{file}` must be a path."));
        }
    }
}

/// Check that a key of the settings is a mapping. It gives the mapping, or
/// an empty one when it is missing or not valid.
fn check_mapping<'a>(
    parent: &'a Map,
    key: &str,
    problems: &mut Vec<String>,
    required: bool,
    path: &str,
) -> &'a Map {
    let name = if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    };
    match parent.get_str(key) {
        None | Some(Value::None) => {
            if required {
                problems.push(format!("{name} is missing."));
            }
            &EMPTY_MAP
        }
        Some(Value::Map(map)) => map,
        Some(_) => {
            problems.push(format!("{name} must be a mapping."));
            &EMPTY_MAP
        }
    }
}

/// Check the `length_size` option of an action: the bytes of the length of a
/// variable length packet.
fn check_length_size(
    name: &str,
    option: Option<&Value>,
    variable_length: bool,
    problems: &mut Vec<String>,
) {
    let Some(option) = option.filter(|option| !matches!(option, Value::None)) else {
        return;
    };
    let valid = matches!(option, Value::Int(size)
        if usize::try_from(*size).is_ok_and(|size| LENGTH_SIZES.contains(&size)));
    if !valid {
        problems.push(format!("{name}.length_size must be 2 or 4."));
    } else if !variable_length {
        problems.push(format!(
            "{name}.length_size needs `variable_length: Yes` in the action."
        ));
    }
}

/// Check one action of the settings and its structs.
fn check_action(name: &str, packet_id: &Value, action: &Value, problems: &mut Vec<String>) {
    if !matches!(packet_id, Value::Int(_)) {
        problems.push(format!(
            "{name}: the packet id must be a number, for example 0x7e."
        ));
    }
    let action = match action {
        Value::None => return,
        Value::Map(action) => action,
        _ => {
            problems.push(format!("{name} must be a mapping."));
            return;
        }
    };

    let variable_length = action.get_str("variable_length").is_some_and(Value::truthy);
    check_length_size(
        name,
        action.get_str("length_size"),
        variable_length,
        problems,
    );

    let structs = match action.get_str("structs") {
        None | Some(Value::None) => return,
        Some(Value::List(structs)) => structs,
        Some(_) => {
            problems.push(format!("{name}.structs must be a list."));
            return;
        }
    };

    for (index, value) in structs.iter().enumerate() {
        let location = format!("{name}.structs[{index}]");
        check_struct(&location, value, problems, true);
        let Value::Map(item) = value else {
            continue;
        };
        if is_repeat(item) {
            check_repeat_struct(&location, item, problems);
        }
        if is_rest(item) {
            check_rest_struct(
                &location,
                item,
                problems,
                variable_length,
                index == structs.len() - 1,
            );
        }
    }
}

/// The `type` of a struct in lower case, when it is text.
fn struct_type(item: &Map) -> Option<String> {
    match item.get_str("type") {
        Some(Value::Str(name)) => Some(name.to_lowercase()),
        _ => None,
    }
}

/// Does the struct have the type `repeat`?
fn is_repeat(item: &Map) -> bool {
    struct_type(item).as_deref() == Some(REPEAT_TYPE)
}

/// Does the struct have `size: rest`?
fn is_rest(item: &Map) -> bool {
    matches!(item.get_str("size"), Some(Value::Str(size)) if size == REST_SIZE)
}

/// Check a struct with the type `repeat`, whose structs are one item of a
/// list.
fn check_repeat_struct(name: &str, item: &Map, problems: &mut Vec<String>) {
    if !is_rest(item) {
        problems.push(format!(
            "{name}.type `{REPEAT_TYPE}` needs `size: {REST_SIZE}`."
        ));
    }

    let items = match item.get_str("structs") {
        Some(Value::List(items)) if !items.is_empty() => items,
        _ => {
            problems.push(format!(
                "{name}.structs must be a list with one struct or more."
            ));
            return;
        }
    };

    for (index, value) in items.iter().enumerate() {
        let location = format!("{name}.structs[{index}]");
        check_struct(&location, value, problems, false);
        if let Value::Map(inner) = value
            && is_rest(inner)
        {
            problems.push(format!(
                "{location}.size `{REST_SIZE}` can not be inside a `{REPEAT_TYPE}` struct."
            ));
        }
    }
}

/// Check a struct with `size: rest`, which takes the bytes left in the body.
fn check_rest_struct(
    name: &str,
    item: &Map,
    problems: &mut Vec<String>,
    variable_length: bool,
    is_last: bool,
) {
    if !matches!(struct_type(item).as_deref(), Some("chars" | REPEAT_TYPE)) {
        problems.push(format!(
            "{name}.size `{REST_SIZE}` needs the type `chars` or `{REPEAT_TYPE}`."
        ));
    }
    if !variable_length {
        problems.push(format!(
            "{name}.size `{REST_SIZE}` needs `variable_length: Yes` in the action."
        ));
    }
    if !is_last {
        problems.push(format!(
            "{name}.size `{REST_SIZE}` must be the last struct of the action."
        ));
    }
}

/// Check one struct of an action.
fn check_struct(name: &str, value: &Value, problems: &mut Vec<String>, allow_repeat: bool) {
    let Value::Map(item) = value else {
        problems.push(format!("{name} must be a mapping."));
        return;
    };

    let known_type = struct_type(item).is_some_and(|kind| {
        StructType::from_name(&kind).is_some() || (allow_repeat && kind == REPEAT_TYPE)
    });
    if !known_type {
        let kind = item.get_str("type").unwrap_or(&Value::None);
        problems.push(format!("{name}.type `{kind}` is not a known struct type."));
    }

    if let Some(size) = item.get_str("size")
        && !matches!(size, Value::None)
        && !is_rest(item)
        && !is_count(size)
    {
        problems.push(format!(
            "{name}.size `{size}` must be a number of 0 or more."
        ));
    }

    match item.get_str("output") {
        None | Some(Value::None) => {}
        Some(Value::Map(output)) => {
            for key in OUTPUT_SIZES {
                if let Some(size) = output.get_str(key)
                    && !matches!(size, Value::None | Value::Int(_))
                {
                    problems.push(format!("{name}.output.{key} `{size}` must be a number."));
                }
            }
        }
        Some(_) => problems.push(format!("{name}.output must be a mapping.")),
    }

    if let Some(reference) = item.get_str("reference")
        && !matches!(reference, Value::None | Value::Map(_))
    {
        problems.push(format!("{name}.reference must be a mapping."));
    }
}

/// Is the value a whole number of 0 or more, as a number or as text?
fn is_count(value: &Value) -> bool {
    match value {
        Value::Int(count) => *count >= 0,
        Value::Str(text) => {
            let text = text.trim();
            !text.is_empty() && text.chars().all(|c| c.is_ascii_digit())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml;

    const VALID: &str = "
Network: {interface: eth0}
Server: {ip: 1.2.3.4, port: 5122, protocol: TCP}
Game:
  node:
    display_message: true
    actions:
      0x7d:
      0x7e:
        title: Tick
        structs:
          - {name: Tick, type: unsigned int, output: {type: hex, auto_zero_fill: true, fill: 12}}
          - {type: chars, size: '3', reference: {1: One}}
  host: {actions: {0x80: {title: Header, variable_length: Yes}}}
";

    fn check(text: &str) -> Result<(), String> {
        validate_settings(&yaml::load(text).expect("valid YAML"))
    }

    #[test]
    fn length_size() {
        let with = |action: &str| {
            check(&format!(
                "Server: {{ip: 1.2.3.4, port: 5122}}\nGame: {{host: {{actions: {{0x80: {action}}}}}}}\n"
            ))
        };
        assert_eq!(with("{variable_length: Yes, length_size: 4}"), Ok(()));
        assert_eq!(with("{variable_length: Yes, length_size: 2}"), Ok(()));
        assert_eq!(
            with("{variable_length: Yes, length_size: 3}"),
            Err(
                "The settings are not valid:\n  - Game.host.actions.128.length_size must be 2 or 4."
                    .to_owned()
            )
        );
        assert_eq!(
            with("{length_size: 4}"),
            Err(
                "The settings are not valid:\n  - Game.host.actions.128.length_size needs `variable_length: Yes` in the action."
                    .to_owned()
            )
        );
    }

    /// The valid settings with the struct 1 of the action 0x7e changed.
    fn with_struct(variable_length: bool, first: &str, second: &str) -> String {
        format!(
            "
Server: {{ip: 1.2.3.4, port: 5122}}
Game:
  node:
    actions:
      0x7e:
        variable_length: {variable_length}
        structs:
          - {first}
          - {second}
"
        )
    }

    fn problem(text: &str) -> String {
        let error = check(text).expect_err("not valid settings");
        error
            .strip_prefix("The settings are not valid:\n  - ")
            .unwrap_or(&error)
            .to_owned()
    }

    #[test]
    fn valid_settings() {
        assert_eq!(check(VALID), Ok(()));
        let display = "\nDisplay: {include: [HOST, '^<-- '], exclude: Tick, log_file: out.log, json_file: out.jsonl}";
        assert_eq!(check(&format!("{VALID}{display}")), Ok(()));
        for proxy in ["", "{}", "{listen: 15122}", "{listen: '0.0.0.0:5122'}"] {
            assert_eq!(check(&format!("{VALID}\nProxy: {proxy}")), Ok(()));
        }
        assert_eq!(
            check("{Server: {}, Game: {host: {display_message: false}}}"),
            Ok(())
        );
        let repeat = with_struct(
            true,
            "{type: int}",
            "{name: Items, type: repeat, size: rest, structs: [{type: unsigned int}, {type: short}]}",
        );
        assert_eq!(check(&repeat), Ok(()));
    }

    #[test]
    fn rules_problems() {
        let rules = "\nRules: {a: {every: 1, log: x}}";
        assert_eq!(check(&format!("{VALID}\nProxy:{rules}")), Ok(()));
        assert_eq!(
            problem(&format!("{VALID}{rules}")),
            "Rules needs the Proxy settings, the rules run in it."
        );
        assert_eq!(
            problem(&format!("{VALID}\nProxy:\nRules: {{a: 1}}")),
            "Rules.a must be a mapping."
        );
    }

    #[test]
    fn whole_file_problems() {
        assert_eq!(
            check("[Server]"),
            Err("The settings must be a mapping.".to_owned())
        );
        assert_eq!(
            check("Network: eth0"),
            Err(
                "The settings are not valid:\n  - Network must be a mapping.\n  \
                 - Server is missing.\n  - Game is missing."
                    .to_owned()
            )
        );
        assert!(
            problem("{Server: {}, Game: {other: 1}}")
                .contains("Game needs the `host` or the `node` settings.")
        );
    }

    #[test]
    fn section_problems() {
        let cases = [
            (
                "Server: {protocol: icmp}\nGame: {node: {display_message: no}}",
                "Server.protocol `icmp` is not one of tcp, udp.",
            ),
            (
                "Server: {}\nGame: {node: [1]}",
                "Game.node must be a mapping.",
            ),
            (
                "Server: {}\nGame: {node: {actions: [1]}}",
                "Game.node.actions must be a mapping.",
            ),
            (
                "Server: {}\nGame: {node: {actions: {'0x7f': }}}",
                "Game.node.actions.0x7f: the packet id must be a number, for example 0x7e.",
            ),
            (
                "Server: {}\nGame: {node: {actions: {0x7f: Tick}}}",
                "Game.node.actions.127 must be a mapping.",
            ),
            (
                "Server: {}\nGame: {node: {actions: {0x7e: {structs: {type: int}}}}}",
                "Game.node.actions.126.structs must be a list.",
            ),
            (
                "Server: {}\nGame: {node: {display_message: no}}\nDisplay: [HOST]",
                "Display must be a mapping.",
            ),
            (
                "Server: {}\nGame: {node: {display_message: no}}\nDisplay: {include: [1]}",
                "Display.include `1` must be text.",
            ),
            (
                "Server: {}\nGame: {node: {display_message: no}}\nDisplay: {log_file: true}",
                "Display.log_file `True` must be a path.",
            ),
            (
                "Server: {}\nGame: {node: {display_message: no}}\nDisplay: {json_file: 1}",
                "Display.json_file `1` must be a path.",
            ),
            (
                "Server: {ip: a, port: 1}\nGame: {node: {display_message: no}}\nProxy: '15122'",
                "Proxy must be a mapping.",
            ),
            (
                "Server: {ip: a, port: 1}\nGame: {node: {display_message: no}}\nProxy: {listen: localhost}",
                "Proxy.listen `localhost` must be `address:port` with a port from 1 to 65535.",
            ),
            (
                "Server: {ip: a}\nGame: {node: {display_message: no}}\nProxy:",
                "Proxy needs Server.port, the server it connects to.",
            ),
            (
                "Server: {ip: a, port: 1, protocol: UDP}\nGame: {node: {display_message: no}}\nProxy: {}",
                "Proxy only works with Server.protocol `tcp`.",
            ),
            (
                "Server: {}\nGame: {node: {display_message: no}}\nInject: {keys: {f5: {side: host, raw: '00'}}}",
                "Inject needs the Proxy settings, the packets are sent through it.",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(problem(text), expected, "{text}");
        }
        assert!(
            problem("Server: {}\nGame: {node: {display_message: no}}\nDisplay: {exclude: '('}")
                .starts_with("Display.exclude `(` is not a valid regular expression: ")
        );
    }

    /// Check the problem of each case: `variable_length` of the action, the
    /// two structs, and the index of the struct with the problem.
    fn assert_struct_problems(cases: &[(bool, &str, &str, usize, &str)]) {
        for &(variable_length, first, second, index, message) in cases {
            let text = with_struct(variable_length, first, second);
            let expected = format!("Game.node.actions.126.structs[{index}]{message}");
            assert_eq!(problem(&text), expected, "{text}");
        }
    }

    #[test]
    fn struct_problems() {
        let int = "{type: int}";
        assert_struct_problems(&[
            (false, int, "int", 1, " must be a mapping."),
            (
                false,
                int,
                "{type: dobule}",
                1,
                ".type `dobule` is not a known struct type.",
            ),
            (
                false,
                int,
                "{name: No type}",
                1,
                ".type `None` is not a known struct type.",
            ),
            (
                false,
                int,
                "{type: chars, size: -1}",
                1,
                ".size `-1` must be a number of 0 or more.",
            ),
            (
                false,
                int,
                "{type: chars, size: three}",
                1,
                ".size `three` must be a number of 0 or more.",
            ),
            (
                false,
                int,
                "{type: chars, size: true}",
                1,
                ".size `True` must be a number of 0 or more.",
            ),
            (
                false,
                "{type: int, output: hex}",
                int,
                0,
                ".output must be a mapping.",
            ),
            (
                false,
                "{type: int, output: {fill_left: a}}",
                int,
                0,
                ".output.fill_left `a` must be a number.",
            ),
            (
                false,
                int,
                "{type: int, reference: [1]}",
                1,
                ".reference must be a mapping.",
            ),
        ]);
    }

    #[test]
    fn rest_problems() {
        let int = "{type: int}";
        let repeat = "{type: repeat, size: rest, structs: [{type: int}]}";
        assert_struct_problems(&[
            (
                true,
                int,
                "{type: int, size: rest}",
                1,
                ".size `rest` needs the type `chars` or `repeat`.",
            ),
            (
                false,
                int,
                "{type: chars, size: rest}",
                1,
                ".size `rest` needs `variable_length: Yes` in the action.",
            ),
            (
                true,
                "{type: chars, size: rest}",
                int,
                0,
                ".size `rest` must be the last struct of the action.",
            ),
            (
                false,
                int,
                repeat,
                1,
                ".size `rest` needs `variable_length: Yes` in the action.",
            ),
            (
                true,
                repeat,
                int,
                0,
                ".size `rest` must be the last struct of the action.",
            ),
        ]);
    }

    #[test]
    fn repeat_problems() {
        let int = "{type: int}";
        assert_struct_problems(&[
            (
                true,
                int,
                "{type: repeat, structs: [{type: int}]}",
                1,
                ".type `repeat` needs `size: rest`.",
            ),
            (
                true,
                int,
                "{type: repeat, size: rest}",
                1,
                ".structs must be a list with one struct or more.",
            ),
            (
                true,
                int,
                "{type: Repeat, size: rest, structs: []}",
                1,
                ".structs must be a list with one struct or more.",
            ),
            (
                true,
                int,
                "{type: repeat, size: rest, structs: [{type: repeat}]}",
                1,
                ".structs[0].type `repeat` is not a known struct type.",
            ),
            (
                true,
                int,
                "{type: repeat, size: rest, structs: [{type: chars, size: rest}]}",
                1,
                ".structs[0].size `rest` can not be inside a `repeat` struct.",
            ),
        ]);
    }

    #[test]
    fn inject_problems() {
        let inject = |keys: &str| {
            format!("{VALID}\nProxy:\nInject: {{keys: {{{keys}: {{side: host, raw: '00'}}}}}}")
        };
        assert_eq!(check(&inject("f5")), Ok(()));
        assert_eq!(check(&inject("ctrl+shift+a")), Ok(()));
        assert_eq!(
            problem(&inject("rightctrl+nokey")),
            "Inject.keys: the key `nokey` is not known. Use the names of the Linux input keys without KEY_, for example rightctrl, f5 or 1."
        );
        let without_proxy = format!("{VALID}\nInject: {{keys: {{f5: {{side: up, raw: '00'}}}}}}");
        assert_eq!(
            problem(&without_proxy),
            "Inject needs the Proxy settings, the packets are sent through it.\n  - Inject.keys.f5.side `up` must be node or host."
        );
    }

    #[test]
    fn listen_addresses() {
        let listen = |text: &str| parse_listen(Some(&yaml::load(text).expect("valid YAML")));
        assert_eq!(parse_listen(None), Ok(("127.0.0.1".to_owned(), 15122)));
        for (text, host, port) in [
            ("~", "127.0.0.1", 15122),
            ("5122", "127.0.0.1", 5122),
            ("'5122'", "127.0.0.1", 5122),
            ("':5122'", "127.0.0.1", 5122),
            ("'0.0.0.0:80'", "0.0.0.0", 80),
            ("'[::1]:80'", "::1", 80),
        ] {
            assert_eq!(listen(text), Ok((host.to_owned(), port)), "{text}");
        }
        for text in ["true", "0", "65536", "host", "'host:'", "'host:port'"] {
            assert!(listen(text).is_err(), "{text}");
        }
    }

    #[test]
    fn control_addresses() {
        let control = |text: &str| parse_control(Some(&yaml::load(text).expect("valid YAML")));
        assert_eq!(parse_control(None), Ok(None));
        assert_eq!(control("~"), Ok(None));
        assert_eq!(
            control("7777"),
            Ok(Some(ControlAddress::Tcp("127.0.0.1".into(), 7777)))
        );
        assert_eq!(
            control("'0.0.0.0:7777'"),
            Ok(Some(ControlAddress::Tcp("0.0.0.0".into(), 7777)))
        );
        assert_eq!(
            control("unix:control.sock"),
            Ok(Some(ControlAddress::Unix("control.sock".into())))
        );
        assert_eq!(
            control("'unix: '"),
            Err("Proxy.control `unix: ` needs the path of the socket after `unix:`.".to_owned())
        );
        assert_eq!(
            control("yes"),
            Err("Proxy.control `True` must be `address:port` with a port from 1 to 65535, or `unix:` and a path.".to_owned())
        );
    }

    #[test]
    fn control_outside_this_computer_is_warned() {
        let warning = |control: &str| {
            control_warning(&yaml::load(&format!("Proxy: {{control: '{control}'}}")).unwrap())
        };
        for control in ["7777", "localhost:7777", "[::1]:7777", "unix:/run/s.sock"] {
            assert_eq!(warning(control), None, "{control}");
        }
        assert_eq!(
            warning("0.0.0.0:7777").as_deref(),
            Some(
                "Warning: Proxy.control listens on 0.0.0.0:7777, outside this computer: \
                 anyone who reaches it can inject packets."
            )
        );
    }
}
