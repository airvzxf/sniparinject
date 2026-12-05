# SniParInject

> **SniParInject is written in Rust from 2.0.0.** The Python package ended
> with 1.6.0 on [PyPI][pypi], and no more releases will come there. The
> settings files stay the same.

> **For educational purposes.** This project is for learning how network
> protocols work. Use it only with your own computers, servers and accounts, or
> with the permission of their owners, and follow the rules of the game.

> **It only works with connections that are not encrypted.** SniParInject reads
> and changes the packets as they travel. If the game encrypts them, you need to
> decrypt every packet, and encrypt it again to change it. Without the source
> code of the game or access to the server, that can be almost impossible.

[![Watch the video: I can see everything this game says][video-image]][video-link]

The video shows SniParInject working with a real game, ManaPlus. The settings of
the game and the bot that hunts alone are in [SniParInject ManaPlus][manaplus],
ready for you to try.

SniParInject is the abbreviation of these three words: Sniffer, Parser and
Inject.
It reads the network packets of a game and prints them as your settings
describe, and as a [proxy](#proxy) it can also inject, change and drop them. It
could be useful for any other network protocol.

Refer to the [To-Do's][todo] list to check what is done and what is coming.

## Run it

### Executable

Every [release][releases] has a static executable for Linux x86-64,
`sniparinject-<version>-linux-x86_64`, with its SHA-256 checksum. It has no
dependencies: libpcap and the C library are inside.

```bash
sha256sum --check sniparinject-3.0.0-linux-x86_64.sha256
chmod +x sniparinject-3.0.0-linux-x86_64
./sniparinject-3.0.0-linux-x86_64 --version
```

To build it from the source, run `./script/build-static.bash` (it needs Docker
or Podman): it writes `dist/sniparinject-<version>-linux-x86_64`, and
`./script/check-static.bash` checks it.

### Cargo

Install it from crates.io with [Rust][rust] 1.85 or newer. It needs libpcap
(`libpcap-dev` in Debian and Ubuntu, `libpcap` in Arch Linux).

```bash
cargo install --locked sniparinject
```

### As a developer

```bash
git clone https://github.com/airvzxf/sniparinject.git
cd sniparinject || exit 123
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo run -- --check settings.yml
```

## Usage

The most basic setup is the settings file and the command `sniparinject`.

`settings.yml`

```yaml
%YAML 1.1
---
Network:
  interface: enp4s0

Server:
  ip: 52.174.196.146
  port: 5122

Game:
  node:
    actions:
      0x7d:
        title: Scenario change
      0x85:
        title: Player move to
        display_message: Yes
        structs:
          - type: chars
            size: 3
            output:
              type: hex
  host:
    actions:
      0x78:
        title: NPC Info
        structs:
          - name: ID
            type: unsigned int
            output:
              type: hex
              auto_zero_fill: Yes
          - type: chars
            size: 1
            output:
              type: hex
          - name: HP
            type: unsigned short
          - name: Max HP
            type: unsigned short
```

The settings, needs to set the network interface which could get by the
command `ip addr` or `ls -1 /sys/class/net`. The next two are the host IP and
its port, in our case we will use the game IP and port. You could use this
command `lsof -i` to show all the process which has connection to the network,
check the column `NAME` to review the connection
`manaplus   5563 wolf ... MSIGT73EVR7RF:55238->52.174.196.146:5122
(ESTABLISHED)`. Also, another command is
`sudo netstat -nap | grep -i NAME_OF_GAME_PROCESS`.

Execute the application:

```bash
# Sniffing a network interface needs root permissions.
sudo sniparinject settings.yml
```

Reading a capture file (`Network.offline`) does not need root. The command
returns `1` and prints the error when the settings are wrong, and `130` when
you stop it with `Ctrl+C`.

### Proxy

With a `Proxy` section in the settings, SniParInject doesn't sniff: the game
connects to it, it forwards every connection to `Server.ip` and
`Server.port`, and it prints the packets that pass through, both ways.

```yaml
Server:
  ip: 52.174.196.146
  port: 5122

Proxy:
  listen: 127.0.0.1:15122
```

When the game takes the server address from another server (for example
after its login), redirect the connections of your user to the proxy, and
run the proxy as root so its own connection reaches the real server:

```bash
sudo iptables -t nat -A OUTPUT -p tcp -d 52.174.196.146 --dport 5122 \
     -m owner --uid-owner "${USER}" -j REDIRECT --to-ports 15122
sudo sniparinject settings.yml
# Remove the rule when you finish: the same command with -D instead of -A.
```

### Inject

With an `Inject` section, a key combination sends a packet through the
proxy: `node` to the server as if the game sent it, `host` to the game as if
the server sent it. Build it from an action of `Game.<side>.actions` with
`packet` and `values`, or give the bytes with `raw`. The keys are read from
`/dev/input` (root or the `input` group), so they work while the game has
the focus and the game still gets them: use keys the game ignores.

```yaml
Inject:
  keys:
    rightctrl+1:
      side: node
      packet: 0x89
      values: [0x0f, 7]
    rightctrl+2:
      side: node
      raw: 7d 00
```

A packet is sent between two game packets, never in the middle of one.

A Rust program can inject packets too: `Proxy::injector(name)` gives an
`Injector`, and `Injector::send(side, payload)` sends `Payload::Raw(bytes)`
or `Payload::Packet { id, values }` to the newest connection while
`Proxy::serve` runs.

To watch the traffic, a Rust program adds a `Hook` with `Proxy::add_hook`
before `Proxy::run`: its `on_event` gets every packet of both sides, the
injected ones too, after the proxy forwards them. A hook only watches; to
answer a packet it keeps an `Injector` and sends with it. To drop or change
the packets on their way, it adds a `Filter` with `Proxy::add_filter`.

Other programs, in any language, drive the proxy through `Proxy.control`: a
TCP address (`127.0.0.1:7777`, or a port alone) or a Unix socket
(`unix:control.sock`, relative to the settings file). Each client sends one
JSON command per line, with the keys of an `Inject` key, and gets every
packet that goes through the proxy as one line of the `json_file` format
(see Display). Anyone who reaches the control can inject packets, so the
proxy and `--check` warn when it listens outside this computer.

```yaml
Proxy:
  listen: 127.0.0.1:15122
  control: 127.0.0.1:7777
```

```bash
nc 127.0.0.1 7777
{"side": "node", "packet": 137, "values": [15, 7]}
{"side": "host", "raw": "7d 00"}
```

A command that can't be read gets a line with `"type": "rejected"`, its
`message` and the `command`. A client can also add a rule, with the keys of a
`Rules` rule (see below), and remove it. The proxy removes the rules of a
client after it leaves:

```json
{"rule": "quiet", "when": {"side": "host", "packet": 141}, "drop": true}
{"remove": "quiet"}
```

### Rules

A `Rules` section makes the proxy react by itself, without a program. A rule
runs `when` a packet goes through, or `every` some seconds, and then it
injects packets (with the keys of an `Inject` key) or prints a `log` message.
It needs the `Proxy` section, and the packets it names must be actions of
`Game`:

```yaml
Rules:
  pick up the acorns:
    when:
      side: host
      packet: 0x9e
      fields:
        Kind: Acorn
    cooldown: 0.5
    inject:
      side: node
      packet: 0x9f
      values: ['{ID}']
    log: Acorn {ID} picked up
  stay awake:
    every: 30
    inject: {side: node, raw: 7d 00}
```

`'{ID}'` is the value of the field `ID` of the packet that matched. Under
`fields`, a field can be a value, a list of values, `{min: 10, max: 20}` or
`{regex: ^Acorn}`. `cooldown` is the rest between two runs in seconds, and
`once: Yes` runs the rule once per connection. The injected packets don't run
any rule, and a rule runs at most 20 times per second. Edit the rules while
the proxy runs: they are read again when the file changes.

A rule with `when` can also stop the packet that matched with `drop: Yes`, or
change its fields with `change`, before it reaches the other side:

```yaml
Rules:
  no chat:
    when: {side: host, packet: 0x8d}
    drop: Yes
  all are acorns:
    when: {side: host, packet: 0x9e}
    change: {Kind: 7}
```

They apply to every packet that matches, whatever the `cooldown`, `once` and
the limit per second. The console shows the packet as it was sent, and then
what the filter did; in the `json_file` it has `"dropped": true`, and the
changed packet comes next with `"injected": true`.

### Example

This example is for the game `Mana Plus`.

[![asciicast][ascii-mana-image]][ascii-mana-link]

This is the original recording, from 2021: the Python version of SniParInject,
written by hand and without artificial intelligence.

Veloren Nemesis Edition compresses its messages, so
[SniParInject Veloren][veloren] adds a bridge that decompresses them into
packets for the `Proxy` of SniParInject, and compresses them back. Its bot is a
filter that injects the moves of the player. This video shows it hunting alone:

[![Watch the video: 4 sheep vs 1 bot][video-veloren-image]][video-veloren-link]

## Settings

The man page `sniparinject-settings(5)` describes every key of the settings
file. Read it with `man -l src/man/sniparinject-settings.5` in the cloned
repository.

This software **does not need** to **modify** any file in the **source code**.
Create a `settings.yml` file which is able to add, modify or remove any parse
rules.

### Examples

The required fields for the `Server` information are `ip`, `port` or both.

```yaml
Network:
  interface: enp4s0

Server:
  ip: 52.174.196.146
  port: 5122
```

---

The default protocol is `TCP` but you can assign the `UDP`.

```yaml
Network:
  interface: enp4s0

Server:
  protocol: UDP
  port: 6666
```

---

Read the packets from a capture file (`pcap` or `pcapng`) instead of the
network interface with `offline`. A relative path is relative to the settings
file. It does not need root permissions, and only the packets to or from the
`Server` `ip` and `port` are parsed.

```yaml
Network:
  offline: capture.pcapng

Server:
  ip: 52.174.196.146
  port: 5122
```

For example, record the game with `tshark`, which also does not need root when
your user is in the `wireshark` group.

```bash
tshark -i enp4s0 -f 'tcp port 5122' -w capture.pcapng
```

---

Choose which lines are printed with `Display`. The patterns are Python regular
expressions that match anywhere in the line, without its colors: `include`
prints only the lines that match one of them, and `exclude` hides the lines
that match any of them. `log_file` appends every line, also the hidden ones, to
a file (relative to the settings file), so you can search it later with
`grep`. Each line starts with the local date and time in milliseconds, and
the proxy also writes there the packets it injects. Like the rest of the
settings, it is read again when the file changes.

`json_file` appends each packet to a file as one JSON object per line
([JSON Lines](https://jsonlines.org/)), for other programs to read: its time,
`type` (`packet`, `unknown` or `error`), `side`, `id`, `title`, `length`, and
the `fields` with their `name`, the `raw` values read from the bytes and the
`value`s as they are printed. A `repeat` struct gives its `items`, and bytes
are hexadecimal text. As `log_file`, it keeps the lines that the filters hide.
The packets that the proxy injects end with `"injected": true`.

```yaml
Display:
  include: '^<-- '
  exclude: [Tick, Ping]
  log_file: packets.log
  json_file: packets.jsonl
```

```json
{"time":"2026-12-02 10:15:42.301","type":"packet","side":"host","id":149,"title":"Being name","fields":[{"name":"ID","raw":[150000],"value":["0x000249f0"]},{"name":"Name","raw":["536e616b6500000000000000000000000000000000000000"],"value":["Snake"]}]}
```

---

This is the basic structure without any rule.

```yaml
Game:
  node:
    actions:
  host:
    actions:
```

---

Example for node, which is the raw data send from your computer to the server.

Here will capture all the packets which start with the id `0x7d` equal to the
raw data `\x7d\x00`. It will print in your console:
`--> Scenario change |` every time your computer send to the server this
packet.

The action `0x85` equal to the raw data `\x85\x00`. It will print in your
console: `--> Player move to | a07f18 |`. Means the player communicate to the
server that it is moving to this position.

```yaml
Game:
  node:
    actions:
      0x7d:
        title: Scenario change
      0x85:
        title: Player move to
        structs:
          - type: chars
            size: 3
            output:
              type: hex
```

---

Same example as above, but we do not want to print the action `Player move to`.
Add `display_message: No` in the action which want to avoid the print.

```yaml
Game:
  node:
    actions:
      0x7d:
        title: Scenario change
      0x85:
        title: Player move to
        display_message: No
        structs:
          - type: chars
            size: 3
            output:
              type: hex
```

---

Same example as above, but we do not want to print any node action, it means
the actions sent by you computer to the server. It will print only the host's
actions. The default value for the node/host or actions is always
`display_message: Yes`, it does need to set explicitly.

```yaml
Game:
  node:
    display_message: No
    actions:
      0x7d:
        title: Scenario change
  host:
    actions:
      0xad:
        title: Scenario change
```

---

What are the structs? It is the way that it will parse the data. Basically,
split the raw data in C types: integer, char, long, float, etc. The names are
the ones of the [Python struct module][structs], and every value is little
endian.

| `type` | Python struct symbol | Size in bytes |
|--------|----------------------|---------------|
| `char` | `c` | 1 |
| `signed char` | `b` | 1 |
| `unsigned char` | `B` | 1 |
| `bool` | `?` | 1 |
| `short` | `h` | 2 |
| `unsigned short` | `H` | 2 |
| `int` | `i` | 4 |
| `unsigned int` | `I` | 4 |
| `long` | `q` | 8 |
| `unsigned long` | `Q` | 8 |
| `half precision` | `e` | 2 |
| `float` | `f` | 4 |
| `double` | `d` | 8 |
| `chars` | `s` | 1, or its `size` |

---

The sniffer checks the settings file when it starts. A missing `Server` or
`Game` section, an unknown struct `type`, a `size` that is not a number, or an
action id that is not a number (`'0x7e'` in quotes is text) stops it with a
list of every problem found.

---

The option `size` returns the number of repeats of this struct. One example is
if the setting's action has `type: int` and `size: 8`, it will returns
`8i` and it is exactly the same to write `iiiiiiii`. The output shows the 8
values separated by commas, for example `1, 2, 3, 4, 5, 6, 7, 8`, and the
`output` and `reference` options apply to each value. In a `chars` struct the
size is the length of the text. The example below will return `5s`.

```yaml
structs:
  - type: chars
    size: 5
```

In a `variable_length` action the last struct can be a `chars` with
`size: rest`. It takes the bytes of the body that the structs before it
leave, so a message of any length is printed as text:

```yaml
0xb4:
  title: NPC message
  variable_length: Yes
  structs:
    - name: NPC
      type: unsigned int
    - name: Text
      type: chars
      size: rest
      output:
        type: text
```

A list that fills the rest of the body, for example the items of a shop, is a
last struct with `type: repeat` and `size: rest`. Its own `structs` are one
item, and the items repeat until the body has fewer bytes than one item. The
output prints the name and the number of items, then each item after `#1`,
`#2`, and so on: `<-- NPC buy list | Length 16 | Items 2 | #1 Price 10 |
Item id 501 | #2 Price 20 | Item id 502 |`. The bytes left after the last
item are printed as `Data`.

```yaml
0xc6:
  title: NPC buy list
  variable_length: Yes
  structs:
    - name: Items
      type: repeat
      size: rest
      structs:
        - name: Price
          type: unsigned int
        - name: Item id
          type: unsigned short
```

---

In this example it will take the raw data and split in two. The first is an
`unsigned int` with `4 bytes` of size and the `char` with `1 byte` of size. The
raw data could be `\x80\x00 \x0f\x00\x00\x00 \xf8`, I split intentional with
spaces to be more clear. The rule in the example take the first
`unsigned short` value as an action ID (`\x80\x00` equal to `0x80`), then
extract as a `unsigned int` the monster ID, and the last byte as an unknown.
The output will be `--> NPC Monster Check | ID 0x0000000f | f8 |`. Note in
the monster ID that the raw data, and the output is different:
`\x0f\x00\x00\x00` vs `0x0000000f`. It is because the numbers are read in
`little-endian`: the first byte is the least significant one, and the output
writes the most significant digits first.

```yaml
Game:
  node:
    actions:
      0x80:
        title: NPC Monster Check
        structs:
          - name: ID
            type: unsigned int
            output:
              type: hex
              auto_zero_fill: Yes
          - type: chars
            size: 1
            output:
              type: hex
```

---

In every struct there is an option to add the name which will display before
the value. In the follow example the first struct does not have the name, and
the second has the name id. The output will be
`--> NPC Monster Check | 56 | ID 78 |`.

```yaml
Game:
  node:
    actions:
      0x80:
        title: NPC Monster Check
        structs:
          - type: unsigned int
          - name: ID
            type: unsigned int
```

---

What happen if I do not use the `output` as an `hex`? It will show the raw
data: `--> NPC Monster Check | ID b'\x0f\x00\x00\x00' |`

```yaml
Game:
  node:
    actions:
      0x80:
        title: NPC Monster Check
        structs:
          - name: ID
            type: chars
            size: 4
```

---

Names and messages are usually `chars` padded with zeros. The `output` type
`text` decodes them as UTF-8 and stops at the first zero byte. Given the raw
data `\x95\x00 \x12\x9f\x8e\x06 Bob\x00...`, the output will be
`<-- Being name | ID 0x068e9f12 | Name Bob |`.

```yaml
Game:
  host:
    actions:
      0x95:
        title: Being name
        structs:
          - name: ID
            type: unsigned int
            output:
              type: hex
              auto_zero_fill: Yes
          - name: Name
            type: chars
            size: 24
            output:
              type: text
```

---

Some packets have a variable length: the two bytes after the ID are the total
length of the packet, including the ID and the length. Set
`variable_length: Yes` in the action: the `structs` parse the body of the
packet, the bytes left in the body are displayed as `Data` in hex, and the
parse continues with the next packet in the same network packet.

Given the raw data `\x00\x80 \x04\x00`, the output will be
`<-- Header only | Length 4 |`.

```yaml
Game:
  host:
    actions:
      0x8000:
        title: Header only
        variable_length: Yes
```

The length takes two bytes, so a packet has at most 65535 bytes. When the game
sends bigger packets, set `length_size: 4` in the action: the four bytes after
the ID are the total length. Given the raw data `\x01\x80 \x06\x00\x00\x00`,
the output will be `<-- Big header | Length 6 |`.

```yaml
Game:
  host:
    actions:
      0x8001:
        title: Big header
        variable_length: Yes
        length_size: 4
```

---

With the `TCP` protocol, one game packet can be split across two or more TCP
segments, and one segment can hold several game packets. The sniffer joins the
segments of each direction in sequence order, skips the retransmitted bytes,
and parses only the complete packets: the size of a packet is its ID plus its
`structs`, or the length after the ID with `variable_length: Yes`. The bytes of
an incomplete packet wait for the next segment. An unknown ID takes all the
data left, because its size is not known, so define the actions of the packets
that come before the ones you study. After a lost segment the stream starts
again from the next one.

---

Take a little break for output and check the `reference` option. In the middle
time that you are parsing the data, some findings will be discovered for
example the ID types of the shop options. It is possible to map this
information and display as a text in the output. Adding `reference:
*node_shop_options` to your settings, it will take the section referring with
the ID `shop_options: &node_shop_options`. If the value is not in the map, it
will print as usual.

Given the raw data `\xc5\x00 \x00`, the output will be
`--> Shop store | ID Buy |`.

Given the raw data `\xc5\x00 \x01`, the output will be
`--> Shop store | ID Sell |`.

Given the raw data `\xc5\x00 \x5a`, the output will be
`--> Shop store | ID 0x5a |`.

```yaml
Game:
  node:
    references:
      shop_options: &node_shop_options
        0x0: 'Buy'
        0x1: 'Sell'
    actions:
      0xc5:
        title: Shop store
        structs:
          - name: ID
            type: unsigned char
            reference: *node_shop_options
            output:
              type: hex
              auto_zero_fill: Yes
```

---

Formatting the `output` is possible with these options `zero_fill`,
`auto_zero_fill`, `fill` and `fill_left`.

- `zero_fill` - Add zeros to the left until the value has this width. For a
  hex value the zeros go after the `0x` prefix: if the output is `0x12` and
  the property is set to `8`, it will display `0x000012`.
- `auto_zero_fill` - Add zeros to the left taking the type of the structure.
  For example if you have an `integer` with `byte size of 4`, but the value
  is `5`. The output without this option will be `0x5`, then if your next
  value is `123456789` the output will be `0x75bcd15`. Keep aligned the output
  and using the property `auto_zero_fill: Yes` it will display both numbers
  as `0x00000005` and `0x075bcd15` because the
  `integer` is `4 bytes` equal to `00 00 00 00` plus the pre-fix `0x`, it means
  10 characters.
- `fill` - Same as `zero_fill` but add blank spaces to the right of the value.
- `fill_left` - Same as the previous option but add blank spaces to the left of
  the value.

```yaml
Game:
  node:
    actions:
      0x146:
        title: NPC Dialog close
        structs:
          - type: unsigned int
            output:
              type: hex
              zero_fill: 20
          - type: unsigned int
            output:
              type: hex
              auto_zero_fill: Yes
          - type: unsigned int
            output:
              type: hex
              fill: 9
          - type: unsigned int
            output:
              type: hex
              fill_left: 17
```

## Endian

The numbers are read in little-endian, the byte order of the game: the first
byte is the least significant one. The action ID, the `variable_length` length
and every number struct follow this order. In this example if you receive a raw
data `ff 00 ab 14 36 f0 1f`. The parse should be:

- ID Action package: `ff 00` = `0x00ff` = `255`.
- ID Monster: `ab 14 36 f0` = `0xf03614ab`.
- Unknown: `1f` = `0x1f` = `31`.

Enjoy!


[pypi]: https://pypi.org/project/sniparinject/

[manaplus]: https://github.com/airvzxf/sniparinject-game-manaplus

[veloren]: https://github.com/airvzxf/sniparinject-game-veloren

[releases]: https://github.com/airvzxf/sniparinject/releases

[rust]: https://www.rust-lang.org/tools/install

[todo]: https://github.com/airvzxf/sniparinject/blob/main/TODO.md

[video-image]: docs/images/video.jpg

[video-link]: https://youtu.be/nect82AEQdc

[video-veloren-image]: docs/images/video-veloren.jpg

[video-veloren-link]: https://youtu.be/eOVZ6kJQiH8

[ascii-mana-image]: docs/images/asciinema-mana-plus.png

[ascii-mana-link]: https://asciinema.org/a/R0mxcmrpWHzX96NDJyc7kyTDB

[structs]: https://docs.python.org/3/library/struct.html#format-characters
