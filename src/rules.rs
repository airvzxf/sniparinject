//! React to the packets that go through the proxy with the `Rules` settings:
//! when a packet matches, or every some seconds, a rule injects packets,
//! which can carry values of the packet that matched, or prints a message. A
//! rule can also drop the packet that matched, or change its fields.

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fancy_regex::Regex;

use crate::display::{Console, report};
use crate::filter::Verdict;
use crate::game::{is_rest, size_count, struct_format};
use crate::inject::{Side, change_field, pack, parse_raw};
use crate::packet::{Content, Event, Field, Item, Packet};
use crate::proxy::{Hook, Injector, Seen};
use crate::settings::{LiveSettings, Settings};
use crate::structs::{REPEAT_TYPE, StructType};
use crate::value::{EMPTY_MAP, Map, Value};

/// How often the proxy looks for the `every` rules that are due, and the
/// shortest `every`.
pub(crate) const TICK: Duration = Duration::from_millis(100);

/// The longest `every` and `cooldown`, in seconds: one day.
const MAX_SECONDS: f64 = 86400.0;

/// The most times that a rule runs in one second, so a rule whose packet
/// makes the server answer with the packet it waits for can not flood it.
const MAX_RUNS: u32 = 20;

/// One rule of the `Rules` settings.
#[derive(Clone, Debug)]
pub struct Rule {
    name: String,
    trigger: Trigger,
    cooldown: Duration,
    once: bool,
    injections: Vec<Injected>,
    log: Option<Vec<Part>>,
    effect: Option<Effect>,
}

/// What a rule does to the packet that matched.
#[derive(Clone, Debug)]
enum Effect {
    Drop,
    /// The new values of the fields, with the `{field}` places.
    Change(Vec<(String, Value)>),
}

/// What makes a rule run.
#[derive(Clone, Debug)]
enum Trigger {
    Packet {
        side: Side,
        id: u16,
        conditions: Vec<(String, Condition)>,
    },
    Every(Duration),
}

/// What the value of a field must be.
#[derive(Clone, Debug)]
enum Condition {
    /// One of these values, as read from the bytes or as printed.
    OneOf(Vec<Value>),
    /// A number between both, included.
    Range(f64, f64),
    /// The printed value has a match.
    Regex(Regex),
}

/// A packet that a rule injects.
#[derive(Clone, Debug)]
struct Injected {
    path: String,
    side: Side,
    content: InjectedContent,
}

#[derive(Clone, Debug)]
enum InjectedContent {
    Raw(Vec<u8>),
    /// The id of an action and its values, with the `{field}` places.
    Action(Value, Option<Value>),
}

/// A piece of a text with `{field}` places.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Text(String),
    Field(String),
}

impl fmt::Display for Rule {
    /// For example `pick up -> host 0x9e` or `stay awake -> every 30 s`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.trigger {
            Trigger::Packet { side, id, .. } => {
                write!(f, "{} -> {} 0x{id:02x}", self.name, side.name())
            }
            Trigger::Every(time) => write!(f, "{} -> every {} s", self.name, time.as_secs_f64()),
        }
    }
}

/// Build every rule of the `Rules` settings.
///
/// # Errors
///
/// Every problem found, one message each.
pub fn build_rules(settings: &Map) -> Result<Vec<Rule>, Vec<String>> {
    let rules = match settings.get_str("Rules") {
        None | Some(Value::None) => return Ok(Vec::new()),
        Some(Value::Map(rules)) => rules,
        Some(_) => return Err(vec!["Rules must be a mapping.".to_owned()]),
    };

    let mut built = Vec::new();
    let mut problems = Vec::new();
    for (name, rule) in rules.iter() {
        match build_rule(settings, name, rule) {
            Ok(rule) => built.push(rule),
            Err(problem) => problems.push(problem),
        }
    }
    if problems.is_empty() {
        Ok(built)
    } else {
        Err(problems)
    }
}

pub(crate) fn build_rule(settings: &Map, name: &Value, rule: &Value) -> Result<Rule, String> {
    let path = format!("Rules.{name}");
    let Value::Map(rule) = rule else {
        return Err(format!("{path} must be a mapping."));
    };

    let (trigger, sample) = match (rule.get_str("when"), rule.get_str("every")) {
        (Some(when), None) => build_when(settings, &format!("{path}.when"), when)?,
        (None, Some(every)) => {
            let time = seconds(&format!("{path}.every"), every, TICK.as_secs_f64())?;
            (Trigger::Every(time), Vec::new())
        }
        _ => return Err(format!("{path} needs `when` or `every`, not both.")),
    };
    let cooldown = match rule.get_str("cooldown") {
        None | Some(Value::None) => Duration::ZERO,
        Some(cooldown) => seconds(&format!("{path}.cooldown"), cooldown, 0.0)?,
    };

    let path_inject = format!("{path}.inject");
    let packets = match rule.get_str("inject") {
        None | Some(Value::None) => &[][..],
        Some(Value::List(packets)) => packets.as_slice(),
        Some(packet) => std::slice::from_ref(packet),
    };
    let mut injections = Vec::with_capacity(packets.len());
    for packet in packets {
        let packet = build_packet(&path_inject, packet)?;
        // The packet must fit its action also with the values of the fields.
        packet.pack(settings, &sample)?;
        injections.push(packet);
    }

    let log = match rule.get_str("log") {
        None | Some(Value::None) => None,
        Some(text) => {
            let path = format!("{path}.log");
            let parts = parse_text(&text.py_str()).map_err(|error| format!("{path}: {error}"))?;
            fill_text(&parts, &sample).map_err(|error| format!("{path}: {error}"))?;
            Some(parts)
        }
    };
    let effect = build_effect(settings, &path, rule, &trigger, &sample)?;
    if injections.is_empty() && log.is_none() && effect.is_none() {
        return Err(format!("{path} needs `inject`, `log`, `drop` or `change`."));
    }

    Ok(Rule {
        name: name.py_str(),
        trigger,
        cooldown,
        once: rule.get_str("once").is_some_and(Value::truthy),
        injections,
        log,
        effect,
    })
}

/// Read the `drop` or the `change` of a rule.
fn build_effect(
    settings: &Map,
    path: &str,
    rule: &Map,
    trigger: &Trigger,
    sample: &[Field],
) -> Result<Option<Effect>, String> {
    let drops = rule.get_str("drop").is_some_and(Value::truthy);
    let change = match rule.get_str("change") {
        None | Some(Value::None) => None,
        Some(Value::Map(change)) if !change.is_empty() => Some(change),
        Some(_) => return Err(format!("{path}.change must be a mapping of fields.")),
    };
    if !drops && change.is_none() {
        return Ok(None);
    }
    if drops && change.is_some() {
        return Err(format!("{path} needs `drop` or `change`, not both."));
    }
    let Trigger::Packet { side, id, .. } = trigger else {
        return Err(format!("{path}: `drop` and `change` need `when`."));
    };
    let Some(change) = change else {
        return Ok(Some(Effect::Drop));
    };

    let fields: Vec<(String, Value)> = change
        .iter()
        .map(|(name, value)| (name.py_str(), value.clone()))
        .collect();
    // The values must fit the packet also with the values of the fields.
    let mut data = vec![0; usize::from(u16::MAX)];
    change_packet(settings, *side, *id, &fields, sample, &mut data)
        .map_err(|error| format!("{path}.change.{error}"))?;
    Ok(Some(Effect::Change(fields)))
}

/// Put the new values in the bytes of a packet.
fn change_packet(
    settings: &Map,
    side: Side,
    id: u16,
    change: &[(String, Value)],
    fields: &[Field],
    data: &mut Vec<u8>,
) -> Result<(), String> {
    let action = settings
        .get_str("Game")
        .and_then(|game| game.get(side.name()))
        .and_then(|side| side.get("actions"))
        .and_then(|actions| actions.as_map().get(&Value::Int(id.into())))
        .unwrap_or(&Value::None);
    for (name, value) in change {
        fill_value(value, fields)
            .and_then(|value| change_field(action, data, name, &value))
            .map_err(|error| format!("{name}: {error}."))?;
    }
    Ok(())
}

/// Read the packet that a rule waits for. It also gives the fields of that
/// packet with zeros, to check the rest of the rule.
fn build_when(settings: &Map, path: &str, when: &Value) -> Result<(Trigger, Vec<Field>), String> {
    let Value::Map(when) = when else {
        return Err(format!("{path} must be a mapping."));
    };
    let side = read_side(path, when)?;
    let id_value = when.get_str("packet").unwrap_or(&Value::None);
    let action = settings
        .get_str("Game")
        .and_then(|game| game.get(side.name()))
        .and_then(|side| side.get("actions"))
        .and_then(|actions| actions.as_map().get(id_value));
    let id = match id_value {
        Value::Int(id) => u16::try_from(*id).ok(),
        _ => None,
    };
    let (Some(id), Some(action)) = (id, action) else {
        return Err(format!(
            "{path}.packet `{id_value}` is not an action of Game.{}.actions.",
            side.name()
        ));
    };

    let sample = sample_fields(action)?;
    let fields = match when.get_str("fields") {
        None | Some(Value::None) => &EMPTY_MAP,
        Some(Value::Map(fields)) => fields,
        Some(_) => return Err(format!("{path}.fields must be a mapping.")),
    };
    let mut conditions = Vec::new();
    for (name, condition) in fields.iter() {
        let name = name.py_str();
        let path = format!("{path}.fields.{name}");
        find_items(&sample, &name).map_err(|error| format!("{path}: {error}"))?;
        conditions.push((name, build_condition(&path, condition)?));
    }
    let trigger = Trigger::Packet {
        side,
        id,
        conditions,
    };
    Ok((trigger, sample))
}

fn build_condition(path: &str, condition: &Value) -> Result<Condition, String> {
    let options = match condition {
        Value::Map(options) => options,
        Value::List(values) => return Ok(Condition::OneOf(values.clone())),
        value => return Ok(Condition::OneOf(vec![value.clone()])),
    };
    if let Some(regex) = options.get_str("regex") {
        return Regex::new(&regex.py_str())
            .map(Condition::Regex)
            .map_err(|error| {
                format!("{path}.regex `{regex}` is not a valid regular expression: {error}.")
            });
    }
    let limit = |key: &str, missing: f64| match options.get_str(key) {
        None => Some(missing),
        Some(value) => number(value),
    };
    match (limit("min", f64::NEG_INFINITY), limit("max", f64::INFINITY)) {
        (Some(min), Some(max)) if min.is_finite() || max.is_finite() => {
            Ok(Condition::Range(min, max))
        }
        _ => Err(format!(
            "{path} must be a value, a list of values, or a mapping with `min` and `max` numbers or a `regex`."
        )),
    }
}

fn build_packet(path: &str, packet: &Value) -> Result<Injected, String> {
    let Value::Map(packet) = packet else {
        return Err(format!("{path} must be a mapping or a list of mappings."));
    };
    let side = read_side(path, packet)?;
    let content = match (packet.get_str("raw"), packet.get_str("packet")) {
        (Some(raw), None) => InjectedContent::Raw(parse_raw(path, raw)?),
        (None, Some(id)) => InjectedContent::Action(id.clone(), packet.get_str("values").cloned()),
        _ => return Err(format!("{path} needs `raw` or `packet`, not both.")),
    };
    Ok(Injected {
        path: path.to_owned(),
        side,
        content,
    })
}

fn read_side(path: &str, map: &Map) -> Result<Side, String> {
    let side = map.get_str("side");
    Side::from_value(side).ok_or_else(|| {
        let side = side.unwrap_or(&Value::None);
        format!("{path}.side `{side}` must be node or host.")
    })
}

fn seconds(path: &str, value: &Value, minimum: f64) -> Result<Duration, String> {
    number(value)
        .filter(|seconds| (minimum..=MAX_SECONDS).contains(seconds))
        .map(Duration::from_secs_f64)
        .ok_or_else(|| {
            format!("{path} `{value}` must be a number of seconds from {minimum} to {MAX_SECONDS}.")
        })
}

fn number(value: &Value) -> Option<f64> {
    match value {
        #[allow(clippy::cast_precision_loss)]
        Value::Int(number) => Some(*number as f64),
        Value::Float(number) => Some(*number),
        _ => None,
    }
}

/// The fields of an action as a packet full of zeros gives them.
fn sample_fields(action: &Value) -> Result<Vec<Field>, String> {
    let structs = match action.get("structs") {
        Some(Value::List(structs)) => structs.as_slice(),
        _ => &[],
    };
    let mut fields = Vec::with_capacity(structs.len());
    for (index, field) in structs.iter().enumerate() {
        let name = field
            .get("name")
            .filter(|name| name.truthy())
            .map(Value::py_str);
        let kind = field.get("type").unwrap_or(&Value::None);
        let content = if kind.py_str().eq_ignore_ascii_case(REPEAT_TYPE) {
            Content::Repeat(Vec::new())
        } else {
            let values = if is_rest(field) {
                vec![Value::Bytes(Vec::new())]
            } else {
                let count = size_count(field, index + 1).map_err(|error| error.0)?;
                let format = struct_format(kind, count).map_err(|error| error.0)?;
                match format.kind {
                    StructType::Chars(_) => vec![Value::Bytes(Vec::new())],
                    kind => vec![kind.read(&vec![0; kind.size()]); format.count.min(65535)],
                }
            };
            let item = |raw: Value| Item {
                value: raw.clone(),
                raw,
            };
            Content::Values(values.into_iter().map(item).collect())
        };
        fields.push(Field { name, content });
    }
    Ok(fields)
}

/// The values of the first field with the name.
fn find_items<'a>(fields: &'a [Field], name: &str) -> Result<&'a [Item], String> {
    fields
        .iter()
        .find_map(|field| match &field.content {
            Content::Values(items) if field.name.as_deref() == Some(name) => Some(items.as_slice()),
            _ => None,
        })
        .ok_or_else(|| format!("the packet of the rule has no field `{name}`."))
}

/// The value as text; the bytes of a text end at the first zero.
fn text(value: &Value) -> String {
    match value {
        Value::Bytes(bytes) => {
            let end = bytes.iter().position(|byte| *byte == 0);
            String::from_utf8_lossy(&bytes[..end.unwrap_or(bytes.len())]).into_owned()
        }
        value => value.py_str(),
    }
}

impl Condition {
    fn matches(&self, item: &Item) -> bool {
        match self {
            Self::OneOf(values) => values.iter().any(|value| {
                value.py_eq(&item.raw)
                    || value.py_eq(&item.value)
                    || matches!(value, Value::Str(expected)
                        if *expected == text(&item.raw) || *expected == text(&item.value))
            }),
            Self::Range(min, max) => {
                number(&item.raw).is_some_and(|number| (*min..=*max).contains(&number))
            }
            Self::Regex(regex) => regex.is_match(&text(&item.value)).unwrap_or(false),
        }
    }
}

/// Split a text at its `{field}` places; `{{` and `}}` are plain braces.
fn parse_text(text: &str) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some(index) = rest.find(['{', '}']) {
        plain.push_str(&rest[..index]);
        let brace = &rest[index..=index];
        rest = &rest[index + 1..];
        if let Some(after) = rest.strip_prefix(brace) {
            plain.push_str(brace);
            rest = after;
            continue;
        }
        let Some((name, after)) = rest.split_once('}').filter(|_| brace == "{") else {
            return Err(format!(
                "`{text}` has a `{brace}` alone; write `{brace}{brace}` for a plain brace."
            ));
        };
        if !plain.is_empty() {
            parts.push(Part::Text(std::mem::take(&mut plain)));
        }
        parts.push(Part::Field(name.trim().to_owned()));
        rest = after;
    }
    plain.push_str(rest);
    if !plain.is_empty() {
        parts.push(Part::Text(plain));
    }
    Ok(parts)
}

/// Write the printed values of the fields in their places.
fn fill_text(parts: &[Part], fields: &[Field]) -> Result<String, String> {
    let mut filled = String::new();
    for part in parts {
        match part {
            Part::Text(text) => filled.push_str(text),
            Part::Field(name) => {
                let values: Vec<String> = find_items(fields, name)?
                    .iter()
                    .map(|item| text(&item.value))
                    .collect();
                filled.push_str(&values.join(", "));
            }
        }
    }
    Ok(filled)
}

/// Put the fields in a value of an action. A `{field}` alone gives the value
/// read from the bytes; inside a longer text, the printed one.
fn fill_value(value: &Value, fields: &[Field]) -> Result<Value, String> {
    let raw = |name: &str| {
        let items = find_items(fields, name)?;
        Ok(match items {
            [item] => item.raw.clone(),
            items => Value::List(items.iter().map(|item| item.raw.clone()).collect()),
        })
    };
    match value {
        Value::Str(text) => {
            let parts = parse_text(text)?;
            match parts.as_slice() {
                [Part::Field(name)] => raw(name),
                parts => fill_text(parts, fields).map(Value::Str),
            }
        }
        Value::List(values) => values
            .iter()
            .map(|value| fill_value(value, fields))
            .collect::<Result<_, _>>()
            .map(Value::List),
        // Without quotes, YAML reads `{field}` as a mapping with that key.
        Value::Map(map) => match map.iter().collect::<Vec<_>>().as_slice() {
            [(name, Value::None)] => raw(&name.py_str()),
            _ => Ok(value.clone()),
        },
        value => Ok(value.clone()),
    }
}

impl Injected {
    fn pack(&self, settings: &Map, fields: &[Field]) -> Result<Vec<u8>, String> {
        match &self.content {
            InjectedContent::Raw(data) => Ok(data.clone()),
            InjectedContent::Action(id, values) => {
                let values = values
                    .as_ref()
                    .map(|values| fill_value(values, fields))
                    .transpose()
                    .map_err(|error| format!("{}.values: {error}", self.path))?;
                pack(settings, &self.path, self.side, id, values.as_ref())
            }
        }
    }
}

/// When a rule ran.
#[derive(Clone, Debug, Default)]
struct History {
    last: Option<Instant>,
    /// The connections where a `once` rule ran.
    connections: HashSet<u64>,
    /// The start of the second that `runs` counts.
    second: Option<Instant>,
    runs: u32,
    /// When an `every` rule runs next.
    next: Option<Instant>,
}

/// A rule at work.
struct Entry {
    rule: Rule,
    history: History,
    /// The control client that gave the rule, or none for the settings.
    client: Option<u64>,
}

impl Entry {
    fn new(rule: Rule, client: Option<u64>) -> Self {
        Self {
            rule,
            history: History::default(),
            client,
        }
    }
}

/// Runs the rules of the settings, read again when the file changes, and the
/// rules of the control clients.
pub(crate) struct Engine {
    settings: LiveSettings,
    revision: u64,
    rules: Vec<Entry>,
    injector: Injector,
    console: Console,
    /// The connection of the `every` rules.
    timed: Option<u64>,
}

impl Engine {
    pub(crate) fn new(
        settings: Settings,
        rules: Vec<Rule>,
        injector: Injector,
        console: Console,
    ) -> Self {
        Self {
            settings: LiveSettings::new(settings),
            revision: 0,
            rules: rules
                .into_iter()
                .map(|rule| Entry::new(rule, None))
                .collect(),
            injector,
            console,
            timed: None,
        }
    }

    /// Build the rules again when the settings file changed. The earlier
    /// rules stay while the new ones have a problem.
    fn refresh(&mut self) {
        self.settings.current();
        let revision = self.settings.revision();
        if revision == self.revision {
            return;
        }
        self.revision = revision;
        let root = self.settings.current().root();
        if !root.truthy() {
            return;
        }
        match build_rules(root.as_map()) {
            Ok(rules) => {
                self.rules.retain(|entry| entry.client.is_some());
                let rules = rules.into_iter().map(|rule| Entry::new(rule, None));
                self.rules.splice(0..0, rules);
            }
            Err(problems) => self.console.with(|output| {
                for problem in problems {
                    let _ = writeln!(output.stderr, "{problem}");
                }
            }),
        }
    }

    /// Add the rule of a control client, in place of its rule with that name.
    pub(crate) fn add(&mut self, client: u64, rule: Rule) {
        self.remove(client, &rule.name);
        self.rules.push(Entry::new(rule, Some(client)));
    }

    /// Remove a rule of a control client. It tells whether there was one.
    pub(crate) fn remove(&mut self, client: u64, name: &str) -> bool {
        let count = self.rules.len();
        self.rules
            .retain(|entry| entry.client != Some(client) || entry.rule.name != name);
        self.rules.len() < count
    }

    /// Remove every rule of a control client that left.
    pub(crate) fn leave(&mut self, client: u64) {
        self.rules.retain(|entry| entry.client != Some(client));
    }

    /// Whether a rule can drop or change the packet that starts with the
    /// data, which can be shorter than the id.
    pub(crate) fn holds(&mut self, from_host: bool, data: &[u8]) -> bool {
        self.refresh();
        self.rules.iter().any(|entry| match &entry.rule.trigger {
            Trigger::Packet { side, id, .. } => {
                entry.rule.effect.is_some()
                    && (*side == Side::Host) == from_host
                    && id.to_le_bytes().starts_with(&data[..data.len().min(2)])
            }
            Trigger::Every(_) => false,
        })
    }

    /// What the rules do to a packet, with all its bytes in `data`. The
    /// limits of the rules do not apply, so no packet slips through.
    pub(crate) fn filter(&mut self, packet: &Packet, data: &[u8]) -> Verdict {
        let settings = self.settings.current().root().as_map();
        let side = if packet.from_host {
            Side::Host
        } else {
            Side::Node
        };
        let mut changed = data.to_vec();
        for Entry { rule, .. } in &self.rules {
            let Some(effect) = rule.effect.as_ref().filter(|_| rule.waits_for(packet)) else {
                continue;
            };
            let Effect::Change(change) = effect else {
                return Verdict::Drop;
            };
            let mut new = changed.clone();
            match change_packet(settings, side, packet.id, change, &packet.fields, &mut new) {
                Ok(()) => changed = new,
                Err(error) => self.console.with(|output| {
                    let _ = writeln!(output.stderr, "Rules.{}.change.{error}", rule.name);
                }),
            }
        }
        if changed == data {
            Verdict::Forward
        } else {
            Verdict::Replace(changed)
        }
    }

    /// Run the `every` rules that are due on the newest connection.
    pub(crate) fn tick(&mut self, connection: u64, now: Instant) {
        self.refresh();
        let restart = self.timed.replace(connection) != Some(connection);
        for index in 0..self.rules.len() {
            let Entry { rule, history, .. } = &mut self.rules[index];
            let Trigger::Every(time) = rule.trigger else {
                continue;
            };
            match history.next {
                Some(next) if !restart => {
                    if now >= next {
                        history.next = Some(now + time);
                        self.run(index, &[], connection, now);
                    }
                }
                _ => history.next = Some(now + time),
            }
        }
    }

    /// Run the rules that wait for the packet.
    fn packet(&mut self, packet: &Packet, connection: u64, now: Instant) {
        self.refresh();
        for index in 0..self.rules.len() {
            let rule = &self.rules[index].rule;
            let acts = rule.log.is_some() || !rule.injections.is_empty();
            if acts && rule.waits_for(packet) {
                self.run(index, &packet.fields, connection, now);
            }
        }
    }

    /// Run a rule, unless its limits stop it.
    fn run(&mut self, index: usize, fields: &[Field], connection: u64, now: Instant) {
        let Entry { rule, history, .. } = &mut self.rules[index];
        let resting = history
            .last
            .is_some_and(|last| now.duration_since(last) < rule.cooldown);
        if resting || history.connections.contains(&connection) {
            return;
        }
        if history
            .second
            .is_none_or(|second| now.duration_since(second) >= Duration::from_secs(1))
        {
            history.second = Some(now);
            history.runs = 0;
        }
        history.runs += 1;
        if history.runs > MAX_RUNS {
            if history.runs == MAX_RUNS + 1 {
                self.console.with(|output| {
                    let _ = writeln!(
                        output.stderr,
                        "Rules.{}: more than {MAX_RUNS} times in one second, the rest are skipped. A `cooldown` avoids it.",
                        rule.name
                    );
                });
            }
            return;
        }
        history.last = Some(now);
        if rule.once {
            history.connections.insert(connection);
        }

        let settings = self.settings.current();
        if let Some(Ok(text)) = rule.log.as_ref().map(|log| fill_text(log, fields)) {
            let message = format!("Rule: {} -> {text}", rule.name);
            self.console
                .with(|output| report(settings, &message, output));
        }
        for packet in &rule.injections {
            match packet.pack(settings.root().as_map(), fields) {
                Ok(data) => self
                    .injector
                    .send_on(connection, &rule.name, packet.side, data),
                Err(error) => self.console.with(|output| {
                    let _ = writeln!(output.stderr, "{error}");
                }),
            }
        }
    }
}

impl Rule {
    fn waits_for(&self, packet: &Packet) -> bool {
        let Trigger::Packet {
            side,
            id,
            conditions,
        } = &self.trigger
        else {
            return false;
        };
        (*side == Side::Host) == packet.from_host
            && *id == packet.id
            && conditions.iter().all(|(name, condition)| {
                find_items(&packet.fields, name)
                    .is_ok_and(|items| items.iter().any(|item| condition.matches(item)))
            })
    }
}

/// The hook that shows the packets to the rules. The injected packets do not
/// run any rule, so the rules can not answer themselves.
pub(crate) struct RuleHook(pub(crate) Arc<Mutex<Engine>>);

impl Hook for RuleHook {
    fn on_event(&mut self, event: &Event, seen: &Seen) {
        if let Event::Packet(packet) = event
            && !seen.injected
        {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .packet(packet, seen.connection, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::SharedBuffer;
    use crate::proxy::Proxy;

    const GAME: &str = "
Server: {ip: 127.0.0.1, port: 5122}
Proxy:
Game:
  host:
    actions:
      0x9e:
        title: Item
        structs:
          - {name: ID, type: unsigned int, output: {type: hex}}
          - {name: Kind, type: short, reference: {7: Acorn}}
          - {name: Owner, type: chars, size: 4}
  node:
    actions:
      0x9f:
        structs: [{name: ID, type: unsigned int}]
      0x8c:
        variable_length: Yes
        structs: [{name: Message, type: chars, size: rest}]
";

    fn load(rules: &str) -> Value {
        crate::yaml::load(&format!("{GAME}Rules:\n{rules}")).unwrap()
    }

    fn rule(rule: &str) -> Result<Rule, String> {
        build_rules(load(&format!("  test: {rule}\n")).as_map())
            .map(|mut rules| rules.remove(0))
            .map_err(|problems| problems.join("\n"))
    }

    fn item(root: &Value, id: u8, kind: u8) -> Packet {
        let settings = Settings::from_value("/nonexistent/settings.yml", root.clone());
        let data = [0x9e, 0, id, 0, 0, 0, kind, 0, b'B', b'o', b'b', 0];
        match crate::parse_packets(&settings, true, &data)
            .events
            .remove(0)
        {
            Event::Packet(packet) => packet,
            Event::Unknown(unknown) => panic!("{unknown:?}"),
        }
    }

    #[test]
    fn conditions() {
        let root = load("");
        let packet = item(&root, 15, 7);
        for (fields, matches) in [
            ("{}", true),
            ("{ID: 15}", true),
            ("{ID: 0xf, Kind: 8}", false),
            ("{Kind: Acorn}", true),
            ("{Kind: [1, 7]}", true),
            ("{ID: {min: 10, max: 15}}", true),
            ("{ID: {min: 16}}", false),
            ("{Owner: Bob}", true),
            ("{Owner: {regex: ^B}}", true),
            ("{Owner: {regex: ^C}}", false),
        ] {
            let rule = rule(&format!(
                "{{when: {{side: host, packet: 0x9e, fields: {fields}}}, log: x}}"
            ))
            .unwrap();
            assert_eq!(rule.waits_for(&packet), matches, "{fields}");
        }
    }

    #[test]
    fn the_fields_go_in_the_packet() {
        let root = load("");
        let packet = item(&root, 15, 7);
        for (inject, data) in [
            (
                "{side: node, packet: 0x9f, values: ['{ID}']}",
                &b"\x9f\0\x0f\0\0\0"[..],
            ),
            (
                "{side: node, packet: 0x9f, values: [{ID}]}",
                b"\x9f\0\x0f\0\0\0",
            ),
            (
                "{side: node, packet: 0x8c, values: ['{{{Owner}}} {Kind}']}",
                b"\x8c\0\x0f\0{Bob} Acorn",
            ),
        ] {
            let rule = rule(&format!(
                "{{when: {{side: host, packet: 0x9e}}, inject: {inject}}}"
            ))
            .unwrap();
            let result = rule.injections[0].pack(root.as_map(), &packet.fields);
            assert_eq!(result.unwrap(), data, "{inject}");
        }
    }

    #[test]
    fn problems() {
        let when = "when: {side: host, packet: 0x9e}";
        for (text, problem) in [
            ("5", "Rules.test must be a mapping."),
            ("{log: x}", "Rules.test needs `when` or `every`, not both."),
            (
                &format!("{{{when}}}"),
                "Rules.test needs `inject`, `log`, `drop` or `change`.",
            ),
            (
                "{every: 1, drop: Yes}",
                "Rules.test: `drop` and `change` need `when`.",
            ),
            (
                &format!("{{{when}, drop: Yes, change: {{ID: 1}}}}"),
                "Rules.test needs `drop` or `change`, not both.",
            ),
            (
                &format!("{{{when}, change: 5}}"),
                "Rules.test.change must be a mapping of fields.",
            ),
            (
                &format!("{{{when}, change: {{Nope: 1}}}}"),
                "Rules.test.change.Nope: the packet has no field `Nope`.",
            ),
            (
                &format!("{{{when}, change: {{Kind: 40000}}}}"),
                "Rules.test.change.Kind: needs a number from -32768 to 32767, not 40000.",
            ),
            (
                "{every: 0.01, log: x}",
                "Rules.test.every `0.01` must be a number of seconds from 0.1 to 86400.",
            ),
            (
                "{when: {side: host, packet: 1}, log: x}",
                "Rules.test.when.packet `1` is not an action of Game.host.actions.",
            ),
            (
                &format!("{{{when}, log: '{{Nope}}'}}"),
                "Rules.test.log: the packet of the rule has no field `Nope`.",
            ),
            (
                &format!("{{{when}, log: 'a }} b'}}"),
                "Rules.test.log: `a } b` has a `}` alone; write `}}` for a plain brace.",
            ),
            (
                "{every: 1, inject: {side: node, packet: 0x9f, values: ['{ID}']}}",
                "Rules.test.inject.values: the packet of the rule has no field `ID`.",
            ),
        ] {
            assert_eq!(rule(text).unwrap_err(), problem);
        }
        let text =
            format!("{{{when}, inject: {{side: node, packet: 0x9f, values: ['{{Owner}}']}}}}");
        assert!(rule(&text).unwrap_err().contains("needs a number"));
    }

    #[test]
    fn the_rules_drop_and_change_the_packets() {
        let verdict = |rules: &str, side: bool, data: &[u8]| {
            let root = load(rules);
            let settings = Settings::from_value("/nonexistent/settings.yml", root.clone());
            let injector = Proxy::new(settings.clone()).unwrap().injector("rule");
            let console = Console::new(SharedBuffer::default(), SharedBuffer::default());
            let built = build_rules(root.as_map()).unwrap();
            let mut engine = Engine::new(settings.clone(), built, injector, console);
            let event = crate::parse_packets(&settings, side, data).events.remove(0);
            let Event::Packet(packet) = event else {
                panic!("{event:?}");
            };
            assert!(engine.holds(side, &data[..1]) && engine.holds(side, data));
            assert!(!engine.holds(!side, data) && !engine.holds(side, b"\x01\0"));
            engine.filter(&packet, data)
        };
        let item = b"\x9e\0\x0f\0\0\0\x07\0Bob\0";
        let when = "when: {side: host, packet: 0x9e, fields: {Kind: Acorn}}";
        let other = "when: {side: host, packet: 0x9e, fields: {Kind: 8}}";
        assert_eq!(
            verdict(&format!("  a: {{{when}, drop: Yes}}\n"), true, item),
            Verdict::Drop
        );
        assert_eq!(
            verdict(&format!("  a: {{{other}, drop: Yes}}\n"), true, item),
            Verdict::Forward
        );
        // The second rule also sees the packet as it was sent.
        let rules = format!(
            "  a: {{{when}, change: {{Kind: 8, Owner: Al}}}}\n  b: {{{when}, change: {{ID: '{{Kind}}'}}}}\n"
        );
        assert_eq!(
            verdict(&rules, true, item),
            Verdict::Replace(b"\x9e\0\x07\0\0\0\x08\0Al\0\0".to_vec())
        );
        assert_eq!(
            verdict(
                "  a: {when: {side: node, packet: 0x8c}, change: {Message: '{Message} all'}}\n",
                false,
                b"\x8c\0\x06\0hi"
            ),
            Verdict::Replace(b"\x8c\0\x0a\0hi all".to_vec())
        );
    }

    #[test]
    fn limits() {
        let (stdout, stderr) = (SharedBuffer::default(), SharedBuffer::default());
        let root = load(
            "  all: {when: {side: host, packet: 0x9e}, log: 'all {ID}'}
  rest: {when: {side: host, packet: 0x9e}, cooldown: 5, log: rest}
  once: {when: {side: host, packet: 0x9e}, once: Yes, log: once}
",
        );
        let settings = Settings::from_value("/nonexistent/settings.yml", root.clone());
        let rules = build_rules(root.as_map()).unwrap();
        let injector = Proxy::new(settings.clone()).unwrap().injector("rule");
        let console = Console::new(stdout.clone(), stderr.clone());
        let mut engine = Engine::new(settings, rules, injector, console);
        let packet = item(&root, 15, 7);
        let start = Instant::now();
        for _ in 0..30 {
            engine.packet(&packet, 1, start);
        }
        engine.packet(&packet, 2, start + Duration::from_secs(6));

        let count = |text: &str| stdout.text().matches(text).count();
        assert_eq!(count("Rule: all -> all 0xf\n"), 21);
        assert_eq!(count("Rule: rest"), 2);
        assert_eq!(count("Rule: once"), 2);
        assert_eq!(stderr.text().matches("more than 20 times").count(), 1);
    }

    #[test]
    fn the_rules_change_with_the_file() {
        let path =
            std::env::temp_dir().join(format!("sniparinject-rules-{}.yml", std::process::id()));
        let write = |rules: &str, seconds: u64| {
            std::fs::write(&path, format!("{GAME}Rules:\n{rules}")).unwrap();
            let time = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
        };
        write("  a: {when: {side: host, packet: 0x9e}, log: one}\n", 1);
        let (stdout, stderr) = (SharedBuffer::default(), SharedBuffer::default());
        let settings = Settings::load(&path).unwrap();
        let rules = build_rules(settings.root().as_map()).unwrap();
        let injector = Proxy::new(settings.clone()).unwrap().injector("rule");
        let console = Console::new(stdout.clone(), stderr.clone());
        let packet = item(settings.root(), 15, 7);
        let mut engine = Engine::new(settings, rules, injector, console);

        engine.packet(&packet, 1, Instant::now());
        write("  a: {when: {side: host, packet: 0x9e}, log: two}\n", 2);
        engine.packet(&packet, 1, Instant::now());
        write("  a: {log: three}\n", 3);
        engine.packet(&packet, 1, Instant::now());
        std::fs::remove_file(&path).unwrap();

        assert_eq!(
            stdout.text(),
            "Rule: a -> one\nRule: a -> two\nRule: a -> two\n"
        );
        assert_eq!(
            stderr.text(),
            "Rules.a needs `when` or `every`, not both.\n"
        );
    }
}
