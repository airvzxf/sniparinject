//! Stand between the game client and the server: forward the bytes both
//! ways, print the game packets, and inject the packets of the `Inject`
//! settings when their keys are pressed.

use std::fmt::Write as _;
use std::mem;
use std::path::PathBuf;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::display::{Console, reason, report};
use crate::game::{complete_length, parse};
use crate::inject::{Injection, Side, build_injections};
use crate::keyboard::{self, Combinations, KeyEvent};
use crate::settings::{LiveSettings, Settings};
use crate::sniffer::parse_port;
use crate::validate::parse_listen;
use crate::value::Value;

/// The most bytes read at once from one side.
const READ_SIZE: usize = 65536;

/// The proxy of the settings.
pub struct Proxy {
    settings: Settings,
    listen: (String, u16),
    server: (String, u16),
    injections: Vec<Injection>,
    device: Option<PathBuf>,
}

impl Proxy {
    /// Read the `Proxy`, `Server` and `Inject` settings.
    ///
    /// # Errors
    ///
    /// The settings are not valid.
    pub fn new(settings: Settings) -> Result<Self, String> {
        let root = settings.root().as_map();
        let listen = parse_listen(
            root.get_str("Proxy")
                .unwrap_or(&Value::None)
                .as_map()
                .get_str("listen"),
        )?;
        let server = root.get_str("Server").unwrap_or(&Value::None).as_map();
        let ip = server.get_str("ip").map(Value::py_str).unwrap_or_default();
        let Some(port) = parse_port(server.get_str("port"))? else {
            return Err("Error: The server port is missing.".to_owned());
        };
        let injections = build_injections(root).map_err(|problems| problems.join("\n"))?;
        let device = root
            .get_str("Inject")
            .unwrap_or(&Value::None)
            .as_map()
            .get_str("device")
            .filter(|device| device.truthy())
            .map(|device| settings.resolve_path(&device.py_str()));

        Ok(Self {
            settings,
            listen,
            server: (ip, port),
            injections,
            device,
        })
    }

    /// The addresses of the proxy and the injections, as printed at the
    /// start.
    #[must_use]
    pub fn summary(&self) -> String {
        let (listen_ip, listen_port) = &self.listen;
        let (host_ip, host_port) = &self.server;
        let mut text = format!(
            "\n=== Proxy ===\nListen:    {listen_ip}:{listen_port}\nHost IP:   {host_ip}\nHost Port: {host_port}\n\n"
        );
        if !self.injections.is_empty() {
            text.push_str("=== Inject ===\n");
            for injection in &self.injections {
                let _ = writeln!(text, "{injection}");
            }
            text.push('\n');
        }
        text
    }

    /// Accept the clients of the listener and connect each one to the
    /// server, forever. The key events come from the keyboards.
    ///
    /// # Errors
    ///
    /// A key name of the injections is not known.
    pub async fn serve(
        self,
        listener: TcpListener,
        console: Console,
        mut keys: UnboundedReceiver<KeyEvent>,
    ) -> Result<(), String> {
        let mut combinations = Combinations::new(&self.injections)?;
        let mut live = LiveSettings::new(self.settings.clone());
        let (events, mut connection_events) = mpsc::unbounded_channel();
        let mut current: Option<Connection> = None;
        let mut next_id = 0_u64;
        let mut reading_keys = true;

        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((client, _)) => {
                        next_id += 1;
                        tokio::spawn(connect(
                            next_id,
                            client,
                            self.server.clone(),
                            self.settings.clone(),
                            console.clone(),
                            events.clone(),
                        ));
                    }
                    Err(error) => console.with(|output| {
                        let _ = writeln!(output.stderr, "Proxy: can not accept a client: {}", reason(&error));
                    }),
                },
                Some(event) = connection_events.recv() => match event {
                    Event::Opened(connection) => current = Some(connection),
                    Event::Closed(id) => {
                        if current.as_ref().is_some_and(|connection| connection.id == id) {
                            current = None;
                        }
                    }
                },
                key = keys.recv(), if reading_keys => match key {
                    Some(key) => {
                        for injection in combinations.handle(key) {
                            inject(injection, current.as_ref(), live.current(), &console);
                        }
                    }
                    None => reading_keys = false,
                },
            }
        }
    }
}

/// Start the proxy of the settings and serve until the program is stopped.
///
/// # Errors
///
/// The settings are not valid or the listen address can not be used.
pub fn run(settings: Settings) -> Result<(), String> {
    let proxy = Proxy::new(settings)?;
    let console = Console::stdio();
    console.with(|output| {
        let _ = write!(output.stdout, "{}", proxy.summary());
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("Proxy: can not start: {}", reason(&error)))?;
    runtime.block_on(async {
        let (ip, port) = &proxy.listen;
        let listener = TcpListener::bind((ip.as_str(), *port))
            .await
            .map_err(|error| format!("Proxy: can not listen on {ip}:{port}: {}", reason(&error)))?;
        let (keys, key_events) = mpsc::unbounded_channel();
        if !proxy.injections.is_empty() {
            keyboard::start(proxy.device.as_deref(), &console, &keys);
        }
        drop(keys);
        proxy.serve(listener, console, key_events).await
    })
}

/// The newest connection, where the injections go.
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

/// Send the packet of an injection on the connection: a `node` packet to the
/// server, a `host` packet to the client.
fn inject(
    injection: &Injection,
    connection: Option<&Connection>,
    settings: &Settings,
    console: &Console,
) {
    let Some(connection) = connection else {
        let message = format!(
            "Inject: {} -> no connection to send the packet.",
            injection.keys
        );
        console.with(|output| report(settings, &message, output));
        return;
    };

    console.with(|output| report(settings, &format!("Inject: {injection}"), output));
    let direction = match injection.side {
        Side::Node => &connection.node,
        Side::Host => &connection.host,
    };
    let _ = direction.send(injection.data.clone());
}

/// Connect a client to the server and copy the bytes both ways until both
/// directions end. When the server can not be reached the client is closed.
async fn connect(
    id: u64,
    client: TcpStream,
    (ip, port): (String, u16),
    settings: Settings,
    console: Console,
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
        Direction::new(false, &settings, &console).pump(client_reader, server_writer, node_packets),
        Direction::new(true, &settings, &console).pump(server_reader, client_writer, host_packets),
    );
    let _ = events.send(Event::Closed(id));
}

/// One direction of a connection: the bytes read from one side are written
/// to the other side as they arrive, and parsed once they make complete game
/// packets. Injected packets go between two game packets.
struct Direction {
    is_host: bool,
    settings: LiveSettings,
    console: Console,
    buffer: Vec<u8>,
    pending: Vec<u8>,
}

impl Direction {
    fn new(is_host: bool, settings: &Settings, console: &Console) -> Self {
        Self {
            is_host,
            settings: LiveSettings::new(settings.clone()),
            console: console.clone(),
            buffer: Vec::new(),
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
                    if writer.write_all(&data[..size]).await.is_err() {
                        break;
                    }
                    self.parse(&data[..size]);
                    if !self.pending.is_empty() && self.buffer.is_empty() {
                        let pending = mem::take(&mut self.pending);
                        if writer.write_all(&pending).await.is_err() {
                            break;
                        }
                    }
                }
                packet = packets.recv(), if injecting => match packet {
                    // When the forwarded bytes end in the middle of a game
                    // packet, the packet waits until that game packet is
                    // complete, so the real traffic is never split.
                    Some(packet) if !self.buffer.is_empty() => self.pending.extend(packet),
                    Some(packet) => {
                        if writer.write_all(&packet).await.is_err() {
                            break;
                        }
                    }
                    None => injecting = false,
                },
            }
        }
        let _ = writer.shutdown().await;
    }

    /// Add the bytes to the buffer and print its complete game packets. An
    /// incomplete packet at the end waits for the next bytes.
    fn parse(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
        let settings = self.settings.current();
        let size = complete_length(settings, self.is_host, &self.buffer);
        if size == 0 {
            return;
        }
        let packets: Vec<u8> = self.buffer.drain(..size).collect();
        self.console
            .with(|output| parse(settings, self.is_host, &packets, output));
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
    }

    #[tokio::test]
    async fn an_injection_waits_for_the_end_of_a_packet() {
        let (console, _, _) = console();
        let (mut source, reader) = tokio::io::duplex(64);
        let (writer, mut target) = tokio::io::duplex(64);
        let (packets, packets_receiver) = mpsc::unbounded_channel();
        let direction = Direction::new(true, &settings(5122, ""), &console);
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
    ) -> (u16, UnboundedSender<KeyEvent>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (keys, key_events) = mpsc::unbounded_channel();
        let proxy = Proxy::new(settings).unwrap();
        tokio::spawn(proxy.serve(listener, console.clone(), key_events));
        (port, keys)
    }

    #[tokio::test]
    async fn forward_and_parse() {
        let (console, stdout, _) = console();
        let (server_port, server) = game_server().await;
        let (port, _keys) = start_proxy(settings(server_port, ""), &console).await;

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
        let (port, _keys) = start_proxy(settings(server_port, ""), &console).await;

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
        let (port, keys) = start_proxy(settings(server_port, inject), &console).await;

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
        let (_, keys) = start_proxy(settings(server_port, &extra), &console).await;

        // KEY_RIGHTCTRL is 97, KEY_1 is 2.
        press(&keys, &[97, 2]);
        press(&keys, &[97, 2]);
        let message = "Inject: rightctrl+1 -> no connection to send the packet.\n";
        wait_for(&stdout, &message.repeat(2)).await;

        let log = std::fs::read_to_string(&log_file).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(log.matches(message).count(), 2, "{log}");
    }
}
