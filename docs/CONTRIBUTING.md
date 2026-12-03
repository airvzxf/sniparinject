# Contributing

❤ Contributions of this project are always welcome!

## GitHub steps

Follow this simple steps to start the adventure:

- [Create a GitHub issue first][new-issue] for new features, changes, bugs,
  doubts, questions or issues.

- Do you want to get your hands dirty? Fork the main branch of the project,
  create a new branch, hack your changes and create a pull request.
  - [Fork a repo][fork-a-repo].
  - [Make a pull request][about-pull-requests].
  - [General information][contribute-github].

- Check the [Read Me file][read-me] and the [To-Do's list][to-do] to get more
  familiar with the project idea, and structure.

- Optional, we can have a Google meeting to discuss the changes, also we can
  share the screen.

## Versioning and releases

- The versions follow [Semantic Versioning][semver]. A breaking change in the
  settings keys, the command line or the Rust library needs a new major
  version.
- Fork the project and open the pull request against `main`.
- Write the changes that the users notice under `Unreleased` in the
  [changelog][changelog].
- A GitHub release publishes the crate in crates.io and attaches the static
  executable.

## Contact

It will be a good idea to create a Slack channel or use other platform, but
this project is very small. My personal email is `israel.alberto.rv@gmail.com`.

## Build the application

### Docker

`./script/build-static.bash` builds the static executable for Linux in `dist/`.

### Local

You need [Rust][rust] 1.85 or newer and libpcap (`libpcap-dev` in Debian and
Ubuntu, `libpcap` in Arch Linux).

```bash
git clone https://github.com/airvzxf/sniparinject.git
cd sniparinject || exit 123
cargo build
```

Before a pull request, run the same checks as the CI:

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
./script/qa-man.bash
```

`tests/corpus/` holds the output that the Python version recorded for 691
parser inputs; read its `README.md` before changing the parser output.

[new-issue]: https://github.com/airvzxf/sniparinject/issues/new

[fork-a-repo]: https://help.github.com/articles/fork-a-repo/

[about-pull-requests]: https://help.github.com/articles/about-pull-requests/

[contribute-github]: https://docs.github.com/en/github/collaborating-with-pull-requests

[read-me]: ../README.md

[semver]: https://semver.org/

[changelog]: ../CHANGELOG.md

[rust]: https://www.rust-lang.org/tools/install

[to-do]: ../TODO.md
