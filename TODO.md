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

- [ ] Explore the games that encrypt their connection. The parser needs plain
  packets, so it does not work with them.
    - [ ] Find which encryption the games use: a standard one (with public and
      private keys) or their own protocol.
    - [ ] Decide where the decryption belongs: in SniParInject, in a separate
      tool, or in external pieces like the settings and the rules.

## Feature

### Settings are the goodies

- [x] Control all from settings.
    - [x] Load settings file every iteration.
    - [x] Create generic source code which take all the information and rules
      from the `settings.yml` file.
    - [x] Override text for host, node and error.

[structs]: https://docs.python.org/3/library/struct.html#format-characters
