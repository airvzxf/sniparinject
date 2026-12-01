//! Sniff the packets of the game server on a network interface, or read
//! them from a capture file, and parse the game data they carry.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap::{Activated, Capture, Device, Linktype};

use crate::display::Output;
use crate::game::{complete_length, parse};
use crate::settings::Settings;
use crate::tcp_stream::TcpStream;
use crate::value::Value;

/// How long the capture waits for packets before it checks again.
const READ_TIMEOUT_MS: i32 = 1000;

/// The transport protocol of the game, `Server.protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// Where and what the sniffer captures, from the `Network` and `Server`
/// sections of the settings.
#[derive(Debug, PartialEq, Eq)]
pub struct SnifferSettings {
    /// The network interface; `None` takes the default one.
    pub interface: Option<String>,
    /// The capture file (pcap or pcapng) read instead of the interface.
    pub offline: Option<PathBuf>,
    pub protocol: Protocol,
    /// The address of the game server.
    pub host_ip: Option<String>,
    /// The port of the game server.
    pub host_port: Option<u16>,
}

impl SnifferSettings {
    /// Read the sniffer settings. A relative capture file starts at the
    /// folder of the settings file.
    ///
    /// # Errors
    ///
    /// The server port is not a number from 1 to 65535.
    pub fn new(settings: &Settings) -> Result<Self, String> {
        let network = settings.section("Network").unwrap_or(&Value::None).as_map();
        let server = settings.section("Server").unwrap_or(&Value::None).as_map();
        let text = |value: Option<&Value>| value.filter(|value| value.truthy()).map(Value::py_str);

        let protocol = text(server.get_str("protocol")).unwrap_or_default();
        Ok(Self {
            interface: text(network.get_str("interface")),
            offline: text(network.get_str("offline")).map(|path| settings.resolve_path(&path)),
            protocol: if protocol.eq_ignore_ascii_case("udp") {
                Protocol::Udp
            } else {
                Protocol::Tcp
            },
            host_ip: text(server.get_str("ip")),
            host_port: parse_port(server.get_str("port"))?,
        })
    }

    /// The capture filter (BPF) that keeps only the packets of the server.
    #[must_use]
    pub fn filter(&self) -> String {
        let mut filter = self.protocol.to_string();
        if let Some(ip) = &self.host_ip {
            let _ = write!(filter, " and host {ip}");
        }
        if let Some(port) = self.host_port {
            let _ = write!(filter, " and port {port}");
        }
        filter
    }

    /// The summary printed before the sniffer starts.
    #[must_use]
    pub fn summary(&self) -> String {
        let optional = |value: Option<String>| value.unwrap_or_else(|| "None".to_owned());
        let source = match &self.offline {
            Some(path) => format!("Offline:   {}", path.display()),
            None => format!("Interface: {}", optional(self.interface.clone())),
        };
        format!(
            "\n=== Network Sniffer ===\n{source}\nProtocol:  {}\nHost IP:   {}\nHost Port: {}\n",
            self.protocol,
            optional(self.host_ip.clone()),
            optional(self.host_port.map(|port| port.to_string())),
        )
    }

    /// The packet goes to or comes from the server.
    fn is_server_packet(&self, segment: &Segment<'_>) -> bool {
        let ip_matches = |ip: &String| {
            [segment.source, segment.destination]
                .iter()
                .any(|address| address.to_string() == *ip)
        };
        self.host_ip.as_ref().is_none_or(ip_matches)
            && self
                .host_port
                .is_none_or(|port| [segment.source_port, segment.destination_port].contains(&port))
    }

    /// The server sent the packet. With only the address or only the port
    /// of the server, that one is enough.
    fn is_host(&self, segment: &Segment<'_>) -> bool {
        let ip = self
            .host_ip
            .as_ref()
            .map(|ip| segment.source.to_string() == *ip);
        let port = self.host_port.map(|port| segment.source_port == port);
        match (ip, port) {
            (Some(ip), Some(port)) => ip && port,
            (ip, port) => ip.unwrap_or(false) || port.unwrap_or(false),
        }
    }
}

/// Convert the server port of the settings to a number.
///
/// # Errors
///
/// The port is not a whole number from 1 to 65535.
pub fn parse_port(port: Option<&Value>) -> Result<Option<u16>, String> {
    let number = match port {
        None | Some(Value::None) => return Ok(None),
        Some(Value::Str(text)) if text.is_empty() => return Ok(None),
        Some(Value::Int(number)) => Some(*number),
        Some(Value::Str(text)) => text.trim().parse::<i128>().ok(),
        Some(_) => None,
    };
    let Some(number) = number else {
        let port = port.map(Value::py_str).unwrap_or_default();
        return Err(format!("Error: The server port `{port}` is not a number."));
    };

    match u16::try_from(number) {
        Ok(port) if port >= 1 => Ok(Some(port)),
        _ => {
            let port = port.map(Value::py_str).unwrap_or_default();
            Err(format!(
                "Error: The server port `{port}` is not between 1 and 65535."
            ))
        }
    }
}

/// The TCP header fields that the stream needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpFlags {
    pub sequence: u32,
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
}

/// One TCP segment or UDP datagram of a captured packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    /// The TCP fields, `None` for UDP.
    pub tcp: Option<TcpFlags>,
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Read the IP and the TCP or UDP layers of a captured packet. Other
    /// packets, or packets that can not be read, give `None`.
    #[must_use]
    pub fn decode(linktype: Linktype, data: &'a [u8], protocol: Protocol) -> Option<Self> {
        let packet = match linktype {
            Linktype::ETHERNET => SlicedPacket::from_ethernet(data),
            Linktype::LINUX_SLL => SlicedPacket::from_linux_sll(data),
            Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => SlicedPacket::from_ip(data),
            // BSD loopback: a 4 bytes address family before the IP header.
            Linktype::NULL | Linktype::LOOP => SlicedPacket::from_ip(data.get(4..)?),
            _ => return None,
        }
        .ok()?;

        let (source, destination) = match packet.net? {
            NetSlice::Ipv4(ip) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
            ),
            NetSlice::Ipv6(ip) => (
                ip.header().source_addr().into(),
                ip.header().destination_addr().into(),
            ),
            NetSlice::Arp(_) => return None,
        };

        match (packet.transport?, protocol) {
            (TransportSlice::Tcp(tcp), Protocol::Tcp) => Some(Self {
                source,
                destination,
                source_port: tcp.source_port(),
                destination_port: tcp.destination_port(),
                tcp: Some(TcpFlags {
                    sequence: tcp.sequence_number(),
                    syn: tcp.syn(),
                    fin: tcp.fin(),
                    rst: tcp.rst(),
                }),
                payload: tcp.payload(),
            }),
            (TransportSlice::Udp(udp), Protocol::Udp) => Some(Self {
                source,
                destination,
                source_port: udp.source_port(),
                destination_port: udp.destination_port(),
                tcp: None,
                payload: udp.payload(),
            }),
            _ => None,
        }
    }

    /// The direction of the segment: its addresses and ports.
    fn key(&self) -> StreamKey {
        (
            self.source,
            self.source_port,
            self.destination,
            self.destination_port,
        )
    }
}

/// One direction of a TCP connection: source address and port, then
/// destination address and port.
type StreamKey = (IpAddr, u16, IpAddr, u16);

/// The settings file, read again when it changes, so the parser uses the
/// new actions without a restart.
struct LiveSettings {
    settings: Settings,
    modified: Option<SystemTime>,
}

impl LiveSettings {
    fn new(settings: Settings) -> Self {
        let modified = modified(settings.path());
        Self { settings, modified }
    }

    /// The settings, read again when the file changed.
    fn current(&mut self) -> &Settings {
        let modified = modified(self.settings.path());
        if modified != self.modified {
            self.modified = modified;
            self.settings = Settings::load_or_empty(self.settings.path());
        }
        &self.settings
    }
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
}

/// Turn the captured packets into game data and parse it.
pub struct Sniffer {
    config: SnifferSettings,
    settings: LiveSettings,
    streams: HashMap<StreamKey, TcpStream>,
}

impl Sniffer {
    /// Prepare the sniffer with the settings.
    ///
    /// # Errors
    ///
    /// The `Network` or `Server` settings are not valid.
    pub fn new(settings: Settings) -> Result<Self, String> {
        Ok(Self {
            config: SnifferSettings::new(&settings)?,
            settings: LiveSettings::new(settings),
            streams: HashMap::new(),
        })
    }

    /// Where and what the sniffer captures.
    #[must_use]
    pub fn config(&self) -> &SnifferSettings {
        &self.config
    }

    /// Capture the packets until the capture file ends, or forever on a
    /// network interface.
    ///
    /// # Errors
    ///
    /// The capture can not be opened, for example without the permission to
    /// capture, or reading it fails.
    pub fn start(&mut self, output: &mut Output<'_>) -> Result<(), String> {
        if let Some(path) = &self.config.offline {
            // The packets of a capture file are filtered in `handle`, so
            // the filter does not need a network interface.
            let capture =
                Capture::from_file(path).map_err(|error| format!("{}: {error}", path.display()))?;
            return self.read(capture, output);
        }

        let device = match &self.config.interface {
            Some(name) => Device::from(name.as_str()),
            None => Device::lookup()
                .map_err(|error| error.to_string())?
                .ok_or("There is no network interface to sniff.")?,
        };
        let name = device.name.clone();
        let mut capture = Capture::from_device(device)
            .and_then(|capture| {
                capture
                    .promisc(true)
                    .immediate_mode(true)
                    .timeout(READ_TIMEOUT_MS)
                    .open()
            })
            .map_err(|error| format!("{name}: {error}"))?;
        let filter = self.config.filter();
        capture
            .filter(&filter, true)
            .map_err(|error| format!("The capture filter `{filter}`: {error}"))?;
        self.read(capture, output)
    }

    /// Handle every packet of an open capture.
    fn read<T: Activated + ?Sized>(
        &mut self,
        mut capture: Capture<T>,
        output: &mut Output<'_>,
    ) -> Result<(), String> {
        let linktype = capture.get_datalink();
        loop {
            match capture.next_packet() {
                Ok(packet) => {
                    if let Some(segment) =
                        Segment::decode(linktype, packet.data, self.config.protocol)
                    {
                        self.handle(&segment, output);
                    }
                }
                Err(pcap::Error::TimeoutExpired) => {}
                Err(pcap::Error::NoMorePackets) => return Ok(()),
                Err(error) => return Err(error.to_string()),
            }
            let _ = output.stdout.flush();
        }
    }

    /// Parse the game data of one segment. A TCP segment joins the stream
    /// of its direction, and only its complete game packets are parsed.
    pub fn handle(&mut self, segment: &Segment<'_>, output: &mut Output<'_>) {
        if self.config.offline.is_some() && !self.config.is_server_packet(segment) {
            return;
        }

        let is_host = self.config.is_host(segment);
        let Some(tcp) = segment.tcp else {
            if !segment.payload.is_empty() {
                parse(self.settings.current(), is_host, segment.payload, output);
            }
            return;
        };

        if tcp.syn {
            self.start_stream(segment, tcp);
        }
        if !segment.payload.is_empty() {
            let data = self.reassemble(segment, tcp, is_host);
            if !data.is_empty() {
                parse(self.settings.current(), is_host, &data, output);
            }
        }
        if tcp.fin || tcp.rst {
            self.close_stream(segment);
        }
    }

    /// Start a new stream for the direction of a SYN segment. A new
    /// connection can use the same addresses and ports as an old one, with
    /// any initial sequence number, so the old stream must not be kept. The
    /// SYN takes one sequence number: the first data byte follows it. A
    /// retransmitted SYN of the stream that is already open keeps it.
    fn start_stream(&mut self, segment: &Segment<'_>, tcp: TcpFlags) {
        let next_sequence = tcp.sequence.wrapping_add(1);
        let key = segment.key();
        if self
            .streams
            .get(&key)
            .is_some_and(|stream| stream.first_sequence() == Some(next_sequence))
        {
            return;
        }

        self.streams
            .insert(key, TcpStream::starting_at(next_sequence));
    }

    /// Forget the stream of a direction that the connection closed (FIN or
    /// RST), so the streams of old connections do not stay in memory. A
    /// stream with segments that wait for a gap is kept: the missing bytes
    /// can still arrive after the FIN.
    fn close_stream(&mut self, segment: &Segment<'_>) {
        let key = segment.key();
        if self
            .streams
            .get(&key)
            .is_some_and(|stream| !stream.has_pending())
        {
            self.streams.remove(&key);
        }
    }

    /// Add the TCP payload to the stream of its direction and take the
    /// complete game packets. An incomplete packet at the end waits in the
    /// stream for the next segment.
    fn reassemble(&mut self, segment: &Segment<'_>, tcp: TcpFlags, is_host: bool) -> Vec<u8> {
        let stream = self.streams.entry(segment.key()).or_default();
        stream.add(tcp.sequence, segment.payload);
        let size = complete_length(self.settings.current(), is_host, stream.buffer());
        stream.pop(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yaml;

    fn config(text: &str) -> Result<SnifferSettings, String> {
        SnifferSettings::new(&Settings::from_value(
            "/games/settings.yml",
            yaml::load(text).expect("valid YAML"),
        ))
    }

    fn segment(source: &str, source_port: u16) -> Segment<'static> {
        Segment {
            source: source.parse().expect("an address"),
            destination: "10.0.0.9".parse().expect("an address"),
            source_port,
            destination_port: 40000,
            tcp: None,
            payload: b"",
        }
    }

    #[test]
    fn settings() {
        let config = config(
            "Network: {interface: eth0, offline: game.pcap}\n\
             Server: {protocol: UDP, ip: 1.2.3.4, port: '5122'}",
        )
        .expect("valid settings");

        assert_eq!(config.interface.as_deref(), Some("eth0"));
        assert_eq!(config.offline, Some(PathBuf::from("/games/game.pcap")));
        assert_eq!(config.protocol, Protocol::Udp);
        assert_eq!(config.host_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(config.host_port, Some(5122));
        assert_eq!(config.filter(), "udp and host 1.2.3.4 and port 5122");
    }

    #[test]
    fn filter_and_summary_without_server() {
        let config = config("Server: {}").expect("valid settings");

        assert_eq!(config.filter(), "tcp");
        assert_eq!(
            config.summary(),
            "\n=== Network Sniffer ===\nInterface: None\nProtocol:  tcp\n\
             Host IP:   None\nHost Port: None\n"
        );
        let config = SnifferSettings {
            host_port: Some(9990),
            ..config
        };
        assert_eq!(config.filter(), "tcp and port 9990");
    }

    #[test]
    fn ports() {
        let port = |text: &str| parse_port(Some(&yaml::load(text).expect("valid YAML")));

        assert_eq!(parse_port(None), Ok(None));
        assert_eq!(port("~"), Ok(None));
        assert_eq!(port("''"), Ok(None));
        assert_eq!(port("80"), Ok(Some(80)));
        assert_eq!(port("' 65535 '"), Ok(Some(65535)));
        assert_eq!(
            port("abc"),
            Err("Error: The server port `abc` is not a number.".to_owned())
        );
        for text in ["0", "65536", "'-1'"] {
            assert!(port(text).is_err_and(|error| error.ends_with("is not between 1 and 65535.")));
        }
    }

    #[test]
    fn host_and_server_packets() {
        let both = config("Server: {ip: 1.2.3.4, port: 5122}").expect("valid settings");
        assert!(both.is_host(&segment("1.2.3.4", 5122)));
        assert!(!both.is_host(&segment("1.2.3.4", 1)));
        assert!(both.is_server_packet(&segment("1.2.3.4", 5122)));
        assert!(!both.is_server_packet(&segment("4.3.2.1", 5122)));

        let only_port = config("Server: {port: 5122}").expect("valid settings");
        assert!(only_port.is_host(&segment("4.3.2.1", 5122)));
        let only_ip = config("Server: {ip: 1.2.3.4}").expect("valid settings");
        assert!(only_ip.is_host(&segment("1.2.3.4", 1)));
        let none = config("Server: {}").expect("valid settings");
        assert!(!none.is_host(&segment("1.2.3.4", 5122)));
        assert!(none.is_server_packet(&segment("4.3.2.1", 1)));
    }

    #[test]
    fn decode_skips_other_protocols() {
        // Ethernet + IPv4 + UDP from 1.2.3.4:5122 with the payload `ab`.
        let mut frame = vec![0; 12];
        frame.extend([0x08, 0x00]);
        frame.extend([
            0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 10, 0, 0, 9,
        ]);
        frame.extend([0x14, 0x02, 0x9c, 0x40, 0, 10, 0, 0, b'a', b'b']);

        let udp = Segment::decode(Linktype::ETHERNET, &frame, Protocol::Udp).expect("UDP");
        assert_eq!(udp.payload, b"ab");
        assert_eq!(udp.source_port, 5122);
        assert_eq!(udp.tcp, None);
        assert_eq!(
            Segment::decode(Linktype::ETHERNET, &frame, Protocol::Tcp),
            None
        );
        assert_eq!(
            Segment::decode(Linktype::RAW, &frame[14..], Protocol::Udp),
            Some(udp)
        );
        assert_eq!(Segment::decode(Linktype(999), &frame, Protocol::Udp), None);
    }
}
