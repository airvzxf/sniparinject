# To-Do's List

## General

- [x] `ELF64` binary file in Linux.
    - [x] Create executable file in Linux.
    - [x] Build the executable file in the GitHub workflows.
- [x] Documentation for the different options in settings.
    - [x] Types: [Python Structs][structs].
    - [x] Linux: Man page.
- [x] Add injection of packages.
    - [x] Run a thread which capture the keyboard events and do some
      injections.
- [x] Add screen filter. Keep internally the outputs and provide commands to
  the user to search specific outputs: `Display.include` and `exclude` choose
  the printed lines, and `Display.log_file` keeps them in a file to search.

- [x] Versioning: stable [SemVer](https://semver.org/) from `1.0.0`. A
  breaking change in the settings keys or the command line needs a new
  major version.

- [x] Add UDP protocol for the sniffer.
- [x] Core module. Extractions and refactors.
    - [x] Create a Python packages (https://pypi.org/) for the `core` module.
        - [x] Name of the project: `SniParInject` = Sniffer, Parser and Inject.
- [x] Port it to Rust: one program in crates.io and a static executable,
  with the same settings files (2.0.0).

- [x] Explore the games that encrypt their connection. The parser needs plain
  packets, so it does not work with them.
    - [x] Find which encryption the games use: a standard one (with public and
      private keys) or their own protocol. They use standard ciphers, but each
      game exchanges the keys in its own way:
        - Steam ([GameNetworkingSockets](https://github.com/ValveSoftware/GameNetworkingSockets)):
          AES-256-GCM, with a Curve25519 key exchange.
        - [Minecraft Java](https://minecraft.wiki/w/Java_Edition_protocol/Encryption):
          AES-CFB8, with an RSA key exchange.
        - World of Warcraft, as
          [TrinityCore](https://github.com/TrinityCore/TrinityCore) implements
          it: AES-256-GCM now, and RC4 in 3.3.5.
        - Unity (Netcode for GameObjects): plain by default. The game can turn
          on DTLS or TLS.
        - Unreal: it has an AES-256-GCM component, which starts disabled. The
          game decides if it uses it.
    - [x] Decide where the decryption belongs: in a separate tool for each
      game, not in SniParInject.

- [x] Create the repository
  [sniparinject-game-veloren](https://github.com/airvzxf/sniparinject-game-veloren)
  for [Veloren Nemesis Edition](https://gitlab.com/airvzxf/veloren-nemesis).
    - [x] Explore the external tool that decompresses and compresses the
      messages of the game.
    - [x] Add a bridge that decompresses the messages of the game into packets
      of SniParInject, and compresses them back.
    - [x] Describe every message of the game in a `settings.yml`.
    - [x] Read, change, drop and inject the packets with the `Proxy` of
      SniParInject, and automate the game with its filters and injector.
    - [ ] Record a new video that shows the output of SniParInject.
- [x] Rename the repository `manaplus-game-sniparinject` to
  [sniparinject-game-manaplus](https://github.com/airvzxf/sniparinject-game-manaplus),
  and update all its references: documents, YouTube, PyPI, crates.io and others.

## Feature

### Settings are the goodies

- [x] Control all from settings.
    - [x] Load settings file every iteration.
    - [x] Create generic source code which take all the information and rules
      from the `settings.yml` file.
    - [x] Override text for host, node and error.

[structs]: https://docs.python.org/3/library/struct.html#format-characters
