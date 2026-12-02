# Reference corpus of the parser output

The exact output of the Python parser for 691 inputs. A new implementation of
the parser must give the same output, character by character, for every case.

| File | Content |
|------|---------|
| `settings/*.yml` | The settings of the cases. `manaplus.yml` is a fixed copy of the ManaPlus game settings. |
| `hand.yml` | Hand written cases for every feature and error of the parser. |
| `cases.jsonl` | Every input, one JSON object per line. |
| `expected.jsonl` | The output of every case, one JSON object per line, in the same order. |

A case in `cases.jsonl`:

```json
{"id": "hand-rest", "source": "hand", "settings": "features.yml", "host": true, "hex": "03000d000100000068656c6c6f"}
```

- `settings`: a file in `settings/`.
- `host`: `true` when the host sent the data, `false` for the node.
- `hex`: the TCP payload. It can hold several packets, or end in an incomplete one.
- `source`: `hand` (from `hand.yml`), `synthetic` (generated for every action of
  the settings), `pcap` (the test capture) or `log:<name>` (the raw data of the
  unknown packets of a live session log).

Its result in `expected.jsonl`:

- `stdout`: what the parser prints, with the ANSI colors.
- `stderr`: the error messages, each one followed by a new line.
- `log`: the lines of `Display.log_file` without their time stamp.
- `complete_length`: how many bytes at the start of the data are complete packets.

The text is JSON escaped, so the colors read as `\u001b[00;93;44m`.

## Update the corpus

The corpus was recorded with the Python version, which ended with 1.6.0, and
it is the reference of the parser now. `cargo test --test corpus` fails when
the output of a case does not match its line in `expected.jsonl`.

To add a case, add its input to `cases.jsonl` (and to `hand.yml` when it is a
hand written case) and its output to `expected.jsonl`, on the same line
number. Never change or remove a recorded case to make the test pass: a
different output is a change of behaviour, and it goes in the changelog.
