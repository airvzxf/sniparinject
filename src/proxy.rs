//! Stand between the game client and the server: forward the bytes both
//! ways, print the game packets, and inject the packets of the `Inject`
//! settings when their keys are pressed, or the packets that an [`Injector`]
//! sends. Each [`Hook`] of the proxy sees the packets too, and the clients
//! of the `Proxy.control` socket can inject and watch them. The `Rules`
//! settings answer them without a program. A [`Filter`] or a rule can drop
//! or change the packets on their way.

use std::fmt::Write as _;
use std::mem;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::time::MissedTickBehavior;

use crate::control::{self, Broadcast, ControlAddress, ControlListener};
use crate::display::{Console, reason, report, show, write_json, write_marked_json};
use crate::filter::{Filter, Filters, Verdict};
use crate::game::{packet_sizes, parse_packets, print_parsed, show_parsed};
use crate::inject::{Injection, Side, build_injections, pack_packet};
use crate::keyboard::{self, Combinations, KeyEvent};
use crate::packet::{self, ParseError, Parsed};
use crate::rules::{Engine, Rule, RuleHook, TICK, build_rules};
use crate::settings::{LiveSettings, Settings};
use crate::sniffer::parse_port;
use crate::validate::{control_warning, parse_control, parse_listen};
use crate::value::Value;

/// The most bytes read at once from one side.
const READ_SIZE: usize = 65536;

/// The proxy of the settings.
pub struct Proxy {
    settings: Settings,
    listen: (String, u16),
    control: Option<ControlAddress>,
    server: (String, u16),
    injections: Vec<Injection>,
    rules: Vec<Rule>,
    device: Option<PathBuf>,
    requests: UnboundedSender<Request>,
    received: UnboundedReceiver<Request>,
    hooks: Vec<Box<dyn Hook>>,
    filters: Vec<Box<dyn Filter>>,
}

/// Watches the packets that go through the proxy, from both sides, the
/// injected ones too, in the order of each direction.
///
/// A hook sees every event of the parser, also the packets that the
/// `display_message` settings hide: [`packet::Event::display`] tells which
/// ones the console shows. The proxy calls a hook after it forwards the
/// packets, so a hook can not change or hold back the traffic, as a
/// [`Filter`] does; to answer a packet, keep an [`Injector`] of the proxy in
/// the hook and send with it.
///
/// The hooks run on the task that forwards the bytes, one call at a time:
/// return quickly, and hand any slow work to another task or thread.
///
/// ```no_run
/// use sniparinject::packet::Event;
/// use sniparinject::proxy::{Hook, Proxy, Seen};
/// use sniparinject::Settings;
///
/// struct Count(usize);
///
/// impl Hook for Count {
///     fn on_event(&mut self, event: &Event, seen: &Seen) {
///         if let Event::Packet(packet) = event
///             && !seen.injected
///         {
///             self.0 += 1;
///             println!("{} game packets, the last one 0x{:04x}", self.0, packet.id);
///         }
///     }
/// }
///
/// # fn main() -> Result<(), String> {
/// let settings = Settings::load("game.yaml")?;
/// let mut proxy = Proxy::new(settings)?;
/// proxy.add_hook(Count(0));
/// proxy.run()
/// # }
/// ```
pub trait Hook: Send {
    /// A packet went through the proxy.
    fn on_event(&mut self, event: &packet::Event, seen: &Seen);

    /// The parser stopped before the end of the data: the events before the
    /// error came to [`Hook::on_event`] first. Nothing happens by default.
    fn on_error(&mut self, error: &ParseError, seen: &Seen) {
        let _ = (error, seen);
    }
}

/// Where the proxy saw the packets of a [`Hook`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Seen {
    /// The connection, numbered from 1 in the order the clients came.
    pub connection: u64,
    /// The proxy injected the packets: they came from the `Inject` keys or
    /// from an [`Injector`], not from the client or the server.
    pub injected: bool,
    /// A filter or a rule did not let the packet through as it was. When it
    /// changed the packet, the new one comes next, as injected.
    pub dropped: bool,
}

/// The hooks and the filters of a proxy, shared by its connections.
#[derive(Clone, Default)]
struct Hooks {
    hooks: Arc<Mutex<Vec<Box<dyn Hook>>>>,
    filters: Arc<Filters>,
}

/// A packet for the proxy to inject.
#[derive(Clone, Debug)]
pub enum Payload {
    /// The bytes of the packet, as they are.
    Raw(Vec<u8>),
    /// An action of `Game.<side>.actions`, packed with the values of its
    /// structs as the `Inject` keys do, with the settings of the moment.
    Packet {
        /// The id of the action.
        id: u16,
        /// One value for each struct of the action.
        values: Vec<Value>,
    },
}

/// Sends packets to the newest connection of a proxy, from any task or
/// thread, while the proxy serves. The console reports each packet as it
/// reports the packets of the `Inject` keys, with the name of the injector
/// in place of the keys.
#[derive(Clone, Debug)]
pub struct Injector {
    name: String,
    requests: UnboundedSender<Request>,
}

impl Injector {
    /// Send a packet: a `node` packet goes to the server, as if the client
    /// sent it; a `host` packet goes to the client, as if the server sent it.
    ///
    /// # Errors
    ///
    /// The proxy has stopped.
    pub fn send(&self, side: Side, payload: Payload) -> Result<(), String> {
        self.requests
            .send(Request {
                connection: None,
                source: self.name.clone(),
                side,
                payload,
            })
            .map_err(|_| "Inject: the proxy has stopped.".to_owned())
    }

    /// Send the packet of a rule on the connection that made it run.
    pub(crate) fn send_on(&self, connection: u64, rule: &str, side: Side, data: Vec<u8>) {
        let _ = self.requests.send(Request {
            connection: Some(connection),
            source: format!("{} {rule}", self.name),
            side,
            payload: Payload::Raw(data),
        });
    }
}

/// A packet to inject and who sent it.
#[derive(Debug)]
struct Request {
    /// The connection of the packet, or the newest one.
    connection: Option<u64>,
    source: String,
    side: Side,
    payload: Payload,
}

impl Proxy {
    /// Read the `Proxy`, `Server`, `Inject` and `Rules` settings.
    ///
    /// # Errors
    ///
    /// The settings are not valid.
    pub fn new(settings: Settings) -> Result<Self, String> {
        let root = settings.root().as_map();
        let proxy = root.get_str("Proxy").unwrap_or(&Value::None).as_map();
        let listen = parse_listen(proxy.get_str("listen"))?;
        let control = parse_control(proxy.get_str("control"))?.map(|control| match control {
            ControlAddress::Unix(path) => {
                ControlAddress::Unix(settings.resolve_path(&path.to_string_lossy()))
            }
            tcp @ ControlAddress::Tcp(..) => tcp,
        });
        let server = root.get_str("Server").unwrap_or(&Value::None).as_map();
        let ip = server.get_str("ip").map(Value::py_str).unwrap_or_default();
        let Some(port) = parse_port(server.get_str("port"))? else {
            return Err("Error: The server port is missing.".to_owned());
        };
        let injections = build_injections(root).map_err(|problems| problems.join("\n"))?;
        let rules = build_rules(root).map_err(|problems| problems.join("\n"))?;
        let device = root
            .get_str("Inject")
            .unwrap_or(&Value::None)
            .as_map()
            .get_str("device")
            .filter(|device| device.truthy())
            .map(|device| settings.resolve_path(&device.py_str()));
        let (requests, received) = mpsc::unbounded_channel();

        Ok(Self {
            settings,
            listen,
            control,
            server: (ip, port),
            injections,
            rules,
            device,
            requests,
            received,
            hooks: Vec::new(),
            filters: Vec::new(),
        })
    }

    /// Add a hook that sees the packets while the proxy serves.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.hooks.push(Box::new(hook));
    }

    /// Add a filter that decides about the packets while the proxy serves.
    pub fn add_filter(&mut self, filter: impl Filter + 'static) {
        self.filters.push(Box::new(filter));
    }

    /// An injector of packets for this proxy, to use while it serves. The
    /// console names the packets that it sends with `name`.
    #[must_use]
    pub fn injector(&self, name: impl Into<String>) -> Injector {
        Injector {
            name: name.into(),
            requests: self.requests.clone(),
        }
    }

    /// The addresses of the proxy and the injections, as printed at the
    /// start.
    #[must_use]
    pub fn summary(&self) -> String {
        let (listen_ip, listen_port) = &self.listen;
        let (host_ip, host_port) = &self.server;
        let mut text = format!(
            "\n=== Proxy ===\nListen:    {listen_ip}:{listen_port}\nHost IP:   {host_ip}\nHost Port: {host_port}\n"
        );
        if let Some(control) = &self.control {
            let _ = writeln!(text, "Control:   {control}");
        }
        text.push('\n');
        if !self.injections.is_empty() {
            text.push_str("=== Inject ===\n");
            for injection in &self.injections {
                let _ = writeln!(text, "{injection}");
            }
            text.push('\n');
        }
        if !self.rules.is_empty() {
            text.push_str("=== Rules ===\n");
            for rule in &self.rules {
                let _ = writeln!(text, "{rule}");
            }
            text.push('\n');
        }
        text
    }

    /// Accept the clients of the listener and connect each one to the
    /// server, forever. The key events come from the keyboards, the other
    /// packets to inject from the injectors and the `Proxy.control` clients.
    ///
    /// # Errors
    ///
    /// A key name of the injections is not known, or the control can not
    /// listen.
    pub async fn serve(
        mut self,
        listener: TcpListener,
        console: Console,
        mut keys: UnboundedReceiver<KeyEvent>,
    ) -> Result<(), String> {
        let mut combinations = Combinations::new(&self.injections)?;
        let engine = Arc::new(Mutex::new(Engine::new(
            self.settings.clone(),
            mem::take(&mut self.rules),
            self.injector("rule"),
            console.clone(),
        )));
        self.start_control(&console, &engine).await?;
        self.hooks.push(Box::new(RuleHook(engine.clone())));
        let mut ticks = tokio::time::interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let Self {
            settings,
            server,
            requests: _requests,
            mut received,
            hooks,
            filters,
            ..
        } = self;
        let hooks = Hooks {
            hooks: Arc::new(Mutex::new(hooks)),
            filters: Arc::new(Filters {
                rules: Some(engine.clone()),
                program: Mutex::new(filters),
            }),
        };
        let mut live = LiveSettings::new(settings.clone());
        let (events, mut connection_events) = mpsc::unbounded_channel();
        let mut connections: Vec<Connection> = Vec::new();
        let mut newest: Option<u64> = None;
        let mut next_id = 0_u64;
        let mut reading_keys = true;

        loop {
            tokio::select! {
                // A connection must be known before the packets that a hook
                // or a rule sends to it.
                biased;
                Some(event) = connection_events.recv() => match event {
                    Event::Opened(connection) => {
                        newest = Some(connection.id);
                        connections.push(connection);
                    }
                    Event::Closed(id) => {
                        connections.retain(|connection| connection.id != id);
                        newest = newest.filter(|newest| *newest != id);
                    }
                },
                accepted = listener.accept() => match accepted {
                    Ok((client, _)) => {
                        next_id += 1;
                        tokio::spawn(connect(
                            next_id,
                            client,
                            server.clone(),
                            settings.clone(),
                            console.clone(),
                            hooks.clone(),
                            events.clone(),
                        ));
                    }
                    Err(error) => console.with(|output| {
                        let _ = writeln!(output.stderr, "Proxy: can not accept a client: {}", reason(&error));
                    }),
                },
                Some(request) = received.recv() => {
                    let id = request.connection.or(newest);
                    let connection = connections.iter().find(|connection| Some(connection.id) == id);
                    inject(&request, connection, live.current(), &console);
                }
                _ = ticks.tick(), if newest.is_some() => {
                    if let Some(id) = newest {
                        engine
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .tick(id, Instant::now());
                    }
                }
                key = keys.recv(), if reading_keys => match key {
                    Some(key) => {
                        for injection in combinations.handle(key) {
                            let request = Request {
                                connection: None,
                                source: injection.keys.clone(),
                                side: injection.side,
                                payload: Payload::Raw(injection.data.clone()),
                            };
                            let connection = connections.iter().find(|connection| Some(connection.id) == newest);
                            inject(&request, connection, live.current(), &console);
                        }
                    }
                    None => reading_keys = false,
                },
            }
        }
    }

    /// Listen for the `Proxy.control` clients, if the settings have it.
    async fn start_control(
        &mut self,
        console: &Console,
        engine: &Arc<Mutex<Engine>>,
    ) -> Result<(), String> {
        if let Some(address) = &self.control {
            let listener = ControlListener::bind(address).await?;
            if let Some(warning) = control_warning(self.settings.root()) {
                console.with(|output| {
                    let _ = writeln!(output.stderr, "{warning}");
                });
            }
            let broadcast = Broadcast::new();
            tokio::spawn(control::serve(
                listener,
                self.injector("control"),
                engine.clone(),
                broadcast.0.clone(),
                self.settings.clone(),
                console.clone(),
            ));
            self.hooks.push(Box::new(broadcast));
        }
        Ok(())
    }

    /// Print the summary, listen, read the keys of the injections, and
    /// serve until the program is stopped, as the `proxy` command does.
    ///
    /// # Errors
    ///
    /// The listen address can not be used or a key name of the injections
    /// is not known.
    pub fn run(self) -> Result<(), String> {
        let console = Console::stdio();
        console.with(|output| {
            let _ = write!(output.stdout, "{}", self.summary());
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("Proxy: can not start: {}", reason(&error)))?;
        runtime.block_on(async {
            let (ip, port) = &self.listen;
            let listener = TcpListener::bind((ip.as_str(), *port))
                .await
                .map_err(|error| {
                    format!("Proxy: can not listen on {ip}:{port}: {}", reason(&error))
                })?;
            let (keys, key_events) = mpsc::unbounded_channel();
            if !self.injections.is_empty() {
                keyboard::start(self.device.as_deref(), &console, &keys);
            }
            drop(keys);
            self.serve(listener, console, key_events).await
        })
    }
}

/// Start the proxy of the settings and serve until the program is stopped.
///
/// # Errors
///
/// The settings are not valid or the listen address can not be used.
pub fn run(settings: Settings) -> Result<(), String> {
    Proxy::new(settings)?.run()
}

/// A connection, where the injections go.
struct Connection {
    id: u64,
    node: UnboundedSender<Vec<u8>>,
    host: UnboundedSender<Vec<u8>>,
}

/// What the connections tell the proxy.
enum Event {
    /// Connected to the server.
    Opened(Connection),
    /// Both directions ended.
    Closed(u64),
}

/// Send the packet of a request on the connection: a `node` packet to the
/// server, a `host` packet to the client. A packet that can not be packed
/// is reported on the error output.
fn inject(
    request: &Request,
    connection: Option<&Connection>,
    settings: &Settings,
    console: &Console,
) {
    let data = match &request.payload {
        Payload::Raw(data) => data.clone(),
        Payload::Packet { id, values } => {
            match pack_packet(settings.root().as_map(), request.side, *id, values) {
                Ok(data) => data,
                Err(error) => {
                    console.with(|output| {
                        let _ = writeln!(output.stderr, "Inject: {} -> {error}", request.source);
                    });
                    return;
                }
            }
        }
    };

    let Some(connection) = connection else {
        let message = format!(
            "Inject: {} -> no connection to send the packet.",
            request.source
        );
        console.with(|output| report(settings, &message, output));
        return;
    };

    let mut message = format!("Inject: {} -> {}", request.source, request.side.name());
    for byte in &data {
        let _ = write!(message, " {byte:02x}");
    }
    console.with(|output| report(settings, &message, output));
    let direction = match request.side {
        Side::Node => &connection.node,
        Side::Host => &connection.host,
    };
    let _ = direction.send(data);
}

/// Connect a client to the server and copy the bytes both ways until both
/// directions end. When the server can not be reached the client is closed.
async fn connect(
    id: u64,
    client: TcpStream,
    (ip, port): (String, u16),
    settings: Settings,
    console: Console,
    hooks: Hooks,
    events: UnboundedSender<Event>,
) {
    let server = match TcpStream::connect((ip.as_str(), port)).await {
        Ok(server) => server,
        Err(error) => {
            console.with(|output| {
                let _ = writeln!(
                    output.stderr,
                    "Proxy: can not connect to {ip}:{port}: {}",
                    reason(&error)
                );
            });
            return;
        }
    };

    let (node, node_packets) = mpsc::unbounded_channel();
    let (host, host_packets) = mpsc::unbounded_channel();
    let _ = events.send(Event::Opened(Connection { id, node, host }));

    let (client_reader, client_writer) = client.into_split();
    let (server_reader, server_writer) = server.into_split();
    tokio::join!(
        Direction::new(id, false, &settings, &console, &hooks).pump(
            client_reader,
            server_writer,
            node_packets
        ),
        Direction::new(id, true, &settings, &console, &hooks).pump(
            server_reader,
            client_writer,
            host_packets
        ),
    );
    let _ = events.send(Event::Closed(id));
}

/// One direction of a connection: the bytes read from one side are written
/// to the other side as they arrive, and parsed once they make complete game
/// packets. Only the packets that a filter can decide about wait until they
/// are complete. Injected packets go between two game packets, and go to the
/// JSON file and the hooks marked as injected.
struct Direction {
    connection: u64,
    is_host: bool,
    settings: LiveSettings,
    console: Console,
    hooks: Hooks,
    /// The bytes of the packet that is not complete yet.
    buffer: Vec<u8>,
    /// How many bytes of the buffer were written already.
    sent: usize,
    pending: Vec<u8>,
}

/// Complete game packets, and what the filters decided about them.
struct Batch {
    data: Vec<u8>,
    verdict: Verdict,
}

impl Direction {
    fn new(
        connection: u64,
        is_host: bool,
        settings: &Settings,
        console: &Console,
        hooks: &Hooks,
    ) -> Self {
        Self {
            connection,
            is_host,
            settings: LiveSettings::new(settings.clone()),
            console: console.clone(),
            hooks: hooks.clone(),
            buffer: Vec::new(),
            sent: 0,
            pending: Vec::new(),
        }
    }

    /// Copy the bytes from the reader to the writer, with the injected
    /// packets, until the reader ends; then end the writer too.
    async fn pump(
        mut self,
        mut reader: impl AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
        mut packets: UnboundedReceiver<Vec<u8>>,
    ) {
        let mut data = vec![0; READ_SIZE];
        let mut injecting = true;
        loop {
            tokio::select! {
                read = reader.read(&mut data) => {
                    let size = match read {
                        Ok(0) | Err(_) => break,
                        Ok(size) => size,
                    };
                    let (output, batches) = self.take(&data[..size]);
                    if writer.write_all(&output).await.is_err() {
                        break;
                    }
                    for batch in &batches {
                        self.record(batch);
                    }
                    if !self.pending.is_empty() && self.sent == 0 {
                        let pending = mem::take(&mut self.pending);
                        if writer.write_all(&pending).await.is_err() {
                            break;
                        }
                        self.record_injected(&pending);
                    }
                }
                packet = packets.recv(), if injecting => match packet {
                    // When the forwarded bytes end in the middle of a game
                    // packet, the packet waits until that game packet is
                    // complete, so the real traffic is never split.
                    Some(packet) if self.sent > 0 => self.pending.extend(packet),
                    Some(packet) => {
                        if writer.write_all(&packet).await.is_err() {
                            break;
                        }
                        self.record_injected(&packet);
                    }
                    None => injecting = false,
                },
            }
        }
        // A packet that never was complete goes as it is.
        let _ = writer.write_all(&self.buffer[self.sent..]).await;
        let _ = writer.shutdown().await;
    }

    /// Add the bytes to the buffer and take its complete game packets out. It
    /// gives the bytes to write now, and the packets to record after that.
    fn take(&mut self, data: &[u8]) -> (Vec<u8>, Vec<Batch>) {
        self.buffer.extend_from_slice(data);
        let seen = self.seen(false, false);
        let filters = &self.hooks.filters;
        let settings = self.settings.current();
        let mut output = Vec::with_capacity(self.buffer.len());
        let mut batches: Vec<Batch> = Vec::new();
        let mut start = 0;
        for size in packet_sizes(settings, self.is_host, &self.buffer) {
            let packet = &self.buffer[start..start + size];
            start += size;
            // It is too late to decide about a packet that was partly sent.
            let sent = self.sent.min(size);
            self.sent -= sent;
            let verdict = if sent > 0 {
                Verdict::Forward
            } else {
                filters.decide(settings, self.is_host, packet, &seen)
            };
            match &verdict {
                Verdict::Forward => output.extend_from_slice(&packet[sent..]),
                Verdict::Drop => {}
                Verdict::Replace(new) => output.extend_from_slice(new),
            }
            match batches.last_mut() {
                Some(last) if last.verdict == Verdict::Forward && verdict == Verdict::Forward => {
                    last.data.extend_from_slice(packet);
                }
                _ => batches.push(Batch {
                    data: packet.to_vec(),
                    verdict,
                }),
            }
        }
        self.buffer.drain(..start);
        if !self.buffer.is_empty() && (self.sent > 0 || !filters.hold(self.is_host, &self.buffer)) {
            output.extend_from_slice(&self.buffer[self.sent..]);
            self.sent = self.buffer.len();
        }
        (output, batches)
    }

    /// Print the packets, write them to the JSON file and show them to the
    /// hooks, with what the filters did.
    fn record(&mut self, batch: &Batch) {
        let is_host = self.is_host;
        let settings = self.settings.current();
        let parsed = parse_packets(settings, is_host, &batch.data);
        let (action, data) = match &batch.verdict {
            Verdict::Forward => {
                self.console
                    .with(|output| print_parsed(settings, &parsed, output));
                self.call_hooks(&parsed, self.seen(false, false));
                return;
            }
            Verdict::Drop => ("dropped", &batch.data),
            Verdict::Replace(new) => ("changed to", new),
        };
        let side = if is_host { Side::Host } else { Side::Node };
        let mut message = format!("Filter: {action} {}", side.name());
        for byte in data {
            let _ = write!(message, " {byte:02x}");
        }
        self.console.with(|output| {
            show_parsed(settings, &parsed, output);
            write_marked_json(settings, &parsed, false, true, output);
            if parsed.events.iter().any(packet::Event::display) {
                show(settings, &message, output);
            }
        });
        self.call_hooks(&parsed, self.seen(false, true));
        if let Verdict::Replace(new) = &batch.verdict {
            self.record_injected(new);
        }
    }

    fn seen(&self, injected: bool, dropped: bool) -> Seen {
        Seen {
            connection: self.connection,
            injected,
            dropped,
        }
    }

    /// Write the injected packets to the JSON file, marked as injected, and
    /// show them to the hooks. The console already reported them.
    fn record_injected(&mut self, packets: &[u8]) {
        let settings = self.settings.current();
        let parsed = parse_packets(settings, self.is_host, packets);
        self.console
            .with(|output| write_json(settings, &parsed, true, output));
        self.call_hooks(&parsed, self.seen(true, false));
    }

    /// Show the events of a parse to every hook, in order.
    fn call_hooks(&self, parsed: &Parsed, seen: Seen) {
        let mut hooks = self
            .hooks
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if hooks.is_empty() {
            return;
        }
        for hook in hooks.iter_mut() {
            for event in &parsed.events {
                hook.on_event(event, &seen);
            }
            if let Some(error) = &parsed.error {
                hook.on_error(error, &seen);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::{SharedBuffer, strip_style};

    const SETTINGS: &str = "\
Server:
  ip: 127.0.0.1
  port: PORT
Proxy:
  listen: 127.0.0.1:15122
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
            output:
              type: hex
              auto_zero_fill: Yes
";

    fn settings(port: u16, extra: &str) -> Settings {
        let text = format!("{}{extra}", SETTINGS.replace("PORT", &port.to_string()));
        Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(&text).unwrap(),
        )
    }

    fn console() -> (Console, SharedBuffer, SharedBuffer) {
        let (stdout, stderr) = (SharedBuffer::default(), SharedBuffer::default());
        (Console::new(stdout.clone(), stderr.clone()), stdout, stderr)
    }

    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn summary() {
        let proxy = Proxy::new(settings(
            5122,
            "Inject:\n  keys:\n    rightctrl+1: {side: node, raw: '7d 00'}\n",
        ))
        .unwrap();
        assert_eq!(
            proxy.summary(),
            "\n=== Proxy ===\nListen:    127.0.0.1:15122\nHost IP:   127.0.0.1\nHost Port: 5122\n\n\
             === Inject ===\nrightctrl+1 -> node 7d 00\n\n"
        );
        let proxy = Proxy::new(settings(5122, "")).unwrap();
        let text = SETTINGS.replace("PORT", "5122").replace(
            "  listen: 127.0.0.1:15122\n",
            "  control: unix:/run/c.sock\n",
        );
        let control = Proxy::new(Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(&text).unwrap(),
        ))
        .unwrap();
        assert!(proxy.summary().ends_with("Host Port: 5122\n\n"));
        assert!(
            control
                .summary()
                .ends_with("Host Port: 5122\nControl:   unix:/run/c.sock\n\n")
        );
    }

    #[tokio::test]
    async fn an_injection_waits_for_the_end_of_a_packet() {
        let (console, _, _) = console();
        let (mut source, reader) = tokio::io::duplex(64);
        let (writer, mut target) = tokio::io::duplex(64);
        let (packets, packets_receiver) = mpsc::unbounded_channel();
        let direction = Direction::new(1, true, &settings(5122, ""), &console, &Hooks::default());
        let pump = tokio::spawn(direction.pump(reader, writer, packets_receiver));

        let mut received = vec![0; 3];
        source.write_all(&[0x80, 0x00, 0x0f]).await.unwrap();
        target.read_exact(&mut received).await.unwrap();
        packets.send(vec![0x7d, 0x00]).unwrap();
        tokio::task::yield_now().await;
        source.write_all(&[0x00, 0x00, 0x00]).await.unwrap();
        drop(source);
        let mut rest = Vec::new();
        target.read_to_end(&mut rest).await.unwrap();
        received.extend(rest);
        pump.await.unwrap();

        assert_eq!(received, [0x80, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x7d, 0x00]);
    }

    /// A game server that reads one packet, answers with one packet split
    /// in two writes, and gives back everything it read.
    async fn game_server() -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = vec![0; 2];
            stream.read_exact(&mut received).await.unwrap();
            stream.write_all(&[0x80, 0x00, 0x0f, 0x00]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            stream.write_all(&[0x00, 0x00]).await.unwrap();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });
        (port, task)
    }

    async fn start_proxy(
        settings: Settings,
        console: &Console,
    ) -> (u16, UnboundedSender<KeyEvent>, Injector) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (keys, key_events) = mpsc::unbounded_channel();
        let proxy = Proxy::new(settings).unwrap();
        let injector = proxy.injector("test");
        tokio::spawn(proxy.serve(listener, console.clone(), key_events));
        (port, keys, injector)
    }

    #[tokio::test]
    async fn forward_and_parse() {
        let (console, stdout, _) = console();
        let (server_port, server) = game_server().await;
        let (port, _keys, _) = start_proxy(settings(server_port, ""), &console).await;

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&[0x7d, 0x00]).await.unwrap();
        let mut answer = vec![0; 6];
        client.read_exact(&mut answer).await.unwrap();
        client.write_all(&[0x7d, 0x00]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();

        assert_eq!(server.await.unwrap(), [0x7d, 0x00, 0x7d, 0x00]);
        assert_eq!(answer, [0x80, 0x00, 0x0f, 0x00, 0x00, 0x00]);
        let output = strip_style(&stdout.text());
        assert_eq!(output.matches("--> Scenario change").count(), 2, "{output}");
        assert_eq!(
            output
                .matches("<-- NPC Monster Check | ID 0x0000000f")
                .count(),
            1,
            "{output}"
        );
    }

    #[tokio::test]
    async fn an_unreachable_server_closes_the_client() {
        let (console, _, stderr) = console();
        let server_port = free_port().await;
        let (port, _keys, _) = start_proxy(settings(server_port, ""), &console).await;

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();

        assert_eq!(data, Vec::<u8>::new());
        assert!(
            stderr.text().starts_with(&format!(
                "Proxy: can not connect to 127.0.0.1:{server_port}: "
            )),
            "{}",
            stderr.text()
        );
    }

    fn press(keys: &UnboundedSender<KeyEvent>, codes: &[u16]) {
        for &code in codes {
            keys.send(KeyEvent {
                kind: 1,
                code,
                value: 1,
            })
            .unwrap();
        }
        for &code in codes.iter().rev() {
            keys.send(KeyEvent {
                kind: 1,
                code,
                value: 0,
            })
            .unwrap();
        }
    }

    /// Wait until the text has the expected part.
    async fn wait_for(buffer: &SharedBuffer, part: &str) {
        for _ in 0..200 {
            if buffer.text().contains(part) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("`{part}` not in `{}`", buffer.text());
    }

    #[tokio::test]
    async fn the_newest_connection_gets_the_injections() {
        let (console, stdout, _) = console();
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let inject = "Inject:\n  keys:\n    f5: {side: host, raw: '7d 00'}\n";
        let (port, keys, _) = start_proxy(settings(server_port, inject), &console).await;

        let first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (_first_server, _) = server.accept().await.unwrap();
        let mut second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (_second_server, _) = server.accept().await.unwrap();
        drop(first);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // KEY_F5 is 63.
        press(&keys, &[63]);
        let mut injected = vec![0; 2];
        second.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x7d, 0x00]);
        wait_for(&stdout, "Inject: f5 -> host 7d 00\n").await;
    }

    #[tokio::test]
    async fn an_injection_without_connection_is_reported_and_logged() {
        let (console, stdout, _) = console();
        let folder =
            std::env::temp_dir().join(format!("sniparinject-proxy-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let log_file = folder.join("log.txt");
        let _ = std::fs::remove_file(&log_file);
        let extra = format!(
            "Display:\n  log_file: {}\nInject:\n  keys:\n    rightctrl+1: {{side: node, raw: '7d 00'}}\n",
            log_file.display()
        );
        let server_port = free_port().await;
        let (_, keys, _) = start_proxy(settings(server_port, &extra), &console).await;

        // KEY_RIGHTCTRL is 97, KEY_1 is 2.
        press(&keys, &[97, 2]);
        press(&keys, &[97, 2]);
        let message = "Inject: rightctrl+1 -> no connection to send the packet.\n";
        wait_for(&stdout, &message.repeat(2)).await;

        let log = std::fs::read_to_string(&log_file).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(log.matches(message).count(), 2, "{log}");
    }

    #[tokio::test]
    async fn an_injector_sends_packets_and_marks_them_in_the_json_file() {
        let (console, stdout, stderr) = console();
        let folder =
            std::env::temp_dir().join(format!("sniparinject-injector-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let json_file = folder.join("packets.jsonl");
        let _ = std::fs::remove_file(&json_file);
        let extra = format!("Display:\n  json_file: {}\n", json_file.display());
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let (port, _keys, injector) = start_proxy(settings(server_port, &extra), &console).await;

        injector
            .send(Side::Node, Payload::Raw(vec![0x7d, 0x00]))
            .unwrap();
        wait_for(
            &stdout,
            "Inject: test -> no connection to send the packet.\n",
        )
        .await;

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut game_server, _) = server.accept().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        injector
            .send(Side::Node, Payload::Raw(vec![0x7d, 0x00]))
            .unwrap();
        let mut injected = vec![0; 2];
        game_server.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x7d, 0x00]);

        let packet = Payload::Packet {
            id: 0x80,
            values: vec![Value::Int(15)],
        };
        injector.send(Side::Host, packet).unwrap();
        let mut injected = vec![0; 6];
        client.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x80, 0x00, 0x0f, 0x00, 0x00, 0x00]);
        wait_for(&stdout, "Inject: test -> host 80 00 0f 00 00 00\n").await;

        let unknown = Payload::Packet {
            id: 0x99,
            values: Vec::new(),
        };
        injector.send(Side::Host, unknown).unwrap();
        wait_for(
            &stderr,
            "Inject: test -> Injector.packet `153` is not an action of Game.host.actions.\n",
        )
        .await;

        let json = std::fs::read_to_string(&json_file).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let lines: Vec<&str> = json.lines().collect();
        assert_eq!(lines.len(), 2, "{json}");
        assert!(
            lines[0].contains(r#""side":"node","id":125,"title":"Scenario change""#)
                && lines[0].ends_with(r#","injected":true}"#),
            "{json}"
        );
        assert!(
            lines[1].contains(r#""side":"host","id":128,"title":"NPC Monster Check""#)
                && lines[1].ends_with(r#","injected":true}"#),
            "{json}"
        );
    }

    #[tokio::test]
    async fn the_rules_answer_the_packets_and_the_clock() {
        let (console, stdout, _) = console();
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let rules = "\
Rules:
  answer:
    when: {side: host, packet: 0x80, fields: {ID: 15}}
    inject: {side: host, packet: 0x80, values: ['{ID}']}
  awake:
    every: 0.1
    once: Yes
    inject: {side: node, raw: 7d 00}
";
        let (port, _keys, _injector) = start_proxy(settings(server_port, rules), &console).await;
        let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut first_server, _) = server.accept().await.unwrap();
        let mut awake = [0; 2];
        first_server.read_exact(&mut awake).await.unwrap();
        assert_eq!(awake, [0x7d, 0x00]);

        // The answer goes to the connection of the packet, not the newest,
        // and does not run the rule again.
        let _second = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut second_server, _) = server.accept().await.unwrap();
        second_server.read_exact(&mut awake).await.unwrap();
        let packet = [0x80, 0x00, 0x0f, 0x00, 0x00, 0x00];
        first_server.write_all(&packet).await.unwrap();
        let mut received = [0; 12];
        first.read_exact(&mut received).await.unwrap();
        assert_eq!(received, [packet, packet].concat()[..]);
        wait_for(&stdout, "Inject: rule answer -> host 80 00 0f 00 00 00\n").await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert_eq!(stdout.text().matches("rule answer").count(), 1);
        assert_eq!(stdout.text().matches("rule awake").count(), 2);
    }

    /// Writes down what it sees, for the tests.
    struct Recorder(Arc<Mutex<Vec<String>>>);

    impl Hook for Recorder {
        fn on_event(&mut self, event: &packet::Event, seen: &Seen) {
            let line = match event {
                packet::Event::Packet(packet) => {
                    format!("packet {} {:#x}", packet.from_host, packet.id)
                }
                packet::Event::Unknown(unknown) => {
                    format!("unknown {} {:#x}", unknown.from_host, unknown.id)
                }
            };
            self.write(&line, seen);
        }

        fn on_error(&mut self, error: &ParseError, seen: &Seen) {
            self.write(
                &format!("error {} {}", error.from_host, error.message),
                seen,
            );
        }
    }

    impl Recorder {
        fn write(&self, line: &str, seen: &Seen) {
            let mut lines = self.0.lock().unwrap();
            let dropped = if seen.dropped { " dropped" } else { "" };
            lines.push(format!(
                "{line} | {} {}{dropped}",
                seen.connection, seen.injected
            ));
        }
    }

    #[tokio::test]
    async fn the_hooks_see_the_packets_and_the_injected_ones() {
        let (console, _, _) = console();
        let (server_port, server) = game_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (_keys, key_events) = mpsc::unbounded_channel();
        let mut proxy = Proxy::new(settings(server_port, "")).unwrap();
        let first = Arc::new(Mutex::new(Vec::new()));
        let second = Arc::new(Mutex::new(Vec::new()));
        proxy.add_hook(Recorder(first.clone()));
        proxy.add_hook(Recorder(second.clone()));
        let injector = proxy.injector("hook");
        tokio::spawn(proxy.serve(listener, console, key_events));

        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(&[0x7d, 0x00]).await.unwrap();
        let mut answer = vec![0; 6];
        client.read_exact(&mut answer).await.unwrap();
        injector
            .send(Side::Host, Payload::Raw(vec![0x80, 0x00, 0x0f]))
            .unwrap();
        let mut injected = vec![0; 3];
        client.read_exact(&mut injected).await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        server.await.unwrap();

        let first = first.lock().unwrap().clone();
        assert_eq!(
            first,
            [
                "packet false 0x7d | 1 false",
                "packet true 0x80 | 1 false",
                "error true The structs need 4 bytes, but the data has 1 byte. | 1 true",
            ],
        );
        assert_eq!(*second.lock().unwrap(), first);
    }

    /// Drops the packets of the ID 1 and changes the ID 2 to 3.
    struct Pick;

    impl Filter for Pick {
        fn filter(&mut self, _packet: &packet::Packet, data: &[u8], _seen: &Seen) -> Verdict {
            match data.get(2) {
                Some(1) => Verdict::Drop,
                Some(2) => Verdict::Replace(vec![0x80, 0, 3, 0, 0, 0]),
                _ => Verdict::Forward,
            }
        }
    }

    #[tokio::test]
    async fn a_filter_drops_and_changes_the_packets() {
        let (console, stdout, _) = console();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hooks = Hooks {
            hooks: Arc::new(Mutex::new(vec![Box::new(Recorder(seen.clone()))])),
            filters: Arc::new(Filters {
                rules: None,
                program: Mutex::new(vec![Box::new(Pick)]),
            }),
        };
        let (mut source, reader) = tokio::io::duplex(64);
        let (writer, mut target) = tokio::io::duplex(64);
        let (packets, packets_receiver) = mpsc::unbounded_channel();
        let direction = Direction::new(1, true, &settings(5122, ""), &console, &hooks);
        let pump = tokio::spawn(direction.pump(reader, writer, packets_receiver));

        // The IDs 1, 2 and 4, and the start of the ID 1 again: it waits, and
        // an injected packet can go before it.
        source
            .write_all(b"\x80\0\x01\0\0\0\x80\0\x02\0\0\0\x80\0\x04\0\0\0\x80")
            .await
            .unwrap();
        let mut received = vec![0; 12];
        target.read_exact(&mut received).await.unwrap();
        assert_eq!(received, b"\x80\0\x03\0\0\0\x80\0\x04\0\0\0");
        packets.send(vec![0x7d, 0x00]).unwrap();
        let mut injected = [0; 2];
        target.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x7d, 0x00]);
        // The rest of the packet, an unknown one, and one that never ends.
        source.write_all(b"\0\x01\0\0\0").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        source.write_all(b"\x99\0\x01").await.unwrap();
        let mut unknown = [0; 3];
        target.read_exact(&mut unknown).await.unwrap();
        source.write_all(b"\x80\0\x01").await.unwrap();
        drop(source);
        let mut rest = Vec::new();
        target.read_to_end(&mut rest).await.unwrap();
        pump.await.unwrap();
        assert_eq!(
            (&unknown, rest.as_slice()),
            (b"\x99\0\x01", &b"\x80\0\x01"[..])
        );

        let output = strip_style(&stdout.text());
        assert_eq!(
            output
                .matches("Filter: dropped host 80 00 01 00 00 00\n")
                .count(),
            2
        );
        assert!(
            output.contains("Filter: changed to host 80 00 03 00 00 00\n"),
            "{output}"
        );
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[..4],
            [
                "packet true 0x80 | 1 false dropped",
                "packet true 0x80 | 1 false dropped",
                "packet true 0x80 | 1 true",
                "packet true 0x80 | 1 false",
            ]
        );
    }

    /// Read one line of a control client.
    async fn read_line(reader: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> String {
        use tokio::io::AsyncBufReadExt as _;
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        line
    }

    /// The rules of a control client drop packets while it stays.
    async fn control_rules(
        mut control: tokio::io::BufReader<TcpStream>,
        mut client: TcpStream,
        mut game_server: TcpStream,
    ) {
        let mut injected = [0; 6];
        // A rule of the client works until the client removes it or leaves.
        control
            .get_mut()
            .write_all(
                b"{\"rule\": \"hide\", \"when\": {\"side\": \"host\", \"packet\": 128}, \"drop\": true}\n{\"remove\": \"nope\"}\n",
            )
            .await
            .unwrap();
        let line = read_line(&mut control).await;
        assert!(
            line.contains("`nope` is not a rule of this client."),
            "{line}"
        );
        let packet = [0x80, 0x00, 0x10, 0x00, 0x00, 0x00];
        game_server.write_all(&packet).await.unwrap();
        let line = read_line(&mut control).await;
        assert!(line.ends_with(",\"dropped\":true}\n"), "{line}");
        control
            .get_mut()
            .write_all(b"{\"remove\": \"hide\"}\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        game_server
            .write_all(&[0x80, 0x00, 0x11, 0x00, 0x00, 0x00])
            .await
            .unwrap();
        client.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x80, 0x00, 0x11, 0x00, 0x00, 0x00]);

        control
            .get_mut()
            .write_all(
                b"{\"rule\": \"hide\", \"when\": {\"side\": \"host\", \"packet\": 128}, \"drop\": true}\n",
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(control);
        let mut back = false;
        for _ in 0..50 {
            game_server.write_all(&packet).await.unwrap();
            let read = client.read_exact(&mut injected);
            let wait = std::time::Duration::from_millis(50);
            if tokio::time::timeout(wait, read).await.is_ok() {
                back = true;
                break;
            }
        }
        assert!(back, "the rule stayed after its client left");
    }

    #[tokio::test]
    async fn a_control_client_injects_and_watches_the_packets() {
        let (console, stdout, stderr) = console();
        let control_port = free_port().await;
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let text = SETTINGS.replace("PORT", &server_port.to_string()).replace(
            "  listen: 127.0.0.1:15122\n",
            &format!("  listen: 127.0.0.1:15122\n  control: {control_port}\n"),
        );
        let settings = Settings::from_value(
            "/nonexistent/settings.yml",
            crate::yaml::load(&text).unwrap(),
        );
        let (port, _keys, _) = start_proxy(settings, &console).await;

        let mut control = None;
        for _ in 0..200 {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", control_port)).await {
                control = Some(stream);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut control = tokio::io::BufReader::new(control.expect("the control socket"));
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut game_server, _) = server.accept().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        client.write_all(&[0x7d, 0x00]).await.unwrap();
        let mut forwarded = vec![0; 2];
        game_server.read_exact(&mut forwarded).await.unwrap();
        let line = read_line(&mut control).await;
        assert!(
            line.contains(r#""type":"packet","side":"node","id":125,"title":"Scenario change""#)
                && line.ends_with("}\n")
                && !line.contains("injected"),
            "{line}"
        );

        control
            .get_mut()
            .write_all(b"{\"side\": \"host\", \"packet\": 128, \"values\": [15]}\n\nnot json\n")
            .await
            .unwrap();
        let mut injected = vec![0; 6];
        client.read_exact(&mut injected).await.unwrap();
        assert_eq!(injected, [0x80, 0x00, 0x0f, 0x00, 0x00, 0x00]);
        let mut lines = [read_line(&mut control).await, read_line(&mut control).await];
        lines.sort_by_key(|line| line.contains("rejected"));
        assert!(
            lines[0].contains(r#""side":"host","id":128,"title":"NPC Monster Check""#)
                && lines[0].ends_with(",\"injected\":true}\n"),
            "{lines:?}"
        );
        assert!(
            lines[1]
                .contains(r#""type":"rejected","message":"Command `not json` is not valid JSON: "#)
                && lines[1].ends_with("\"command\":\"not json\"}\n"),
            "{lines:?}"
        );
        wait_for(&stdout, "Inject: control -> host 80 00 0f 00 00 00\n").await;
        wait_for(&stderr, "Control: Command `not json` is not valid JSON: ").await;

        control_rules(control, client, game_server).await;
    }

    #[tokio::test]
    async fn a_control_listens_on_a_unix_socket() {
        let (console, _, _) = console();
        let folder =
            std::env::temp_dir().join(format!("sniparinject-control-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let socket = folder.join("control.sock");
        // A socket left by an earlier run is replaced.
        drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let text = SETTINGS.replace("PORT", &server_port.to_string()).replace(
            "  listen: 127.0.0.1:15122\n",
            "  listen: 127.0.0.1:15122\n  control: unix:control.sock\n",
        );
        let settings = Settings::from_value(
            folder.join("settings.yml"),
            crate::yaml::load(&text).unwrap(),
        );
        let (port, _keys, _) = start_proxy(settings, &console).await;

        let mut control = None;
        for _ in 0..200 {
            if let Ok(stream) = tokio::net::UnixStream::connect(&socket).await {
                control = Some(stream);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let mut control = control.expect("the control socket");
        let _client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut game_server, _) = server.accept().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        control
            .write_all(b"{\"side\": \"node\", \"raw\": \"7d 00\"}\n")
            .await
            .unwrap();
        let mut injected = vec![0; 2];
        game_server.read_exact(&mut injected).await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(injected, [0x7d, 0x00]);
    }
}
