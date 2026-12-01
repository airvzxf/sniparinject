#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Build the reference corpus of the parser output.

    script/corpus.py cases [--log NAME=PATH ...]
        Write test/corpus/cases.jsonl: the hand written cases of hand.yml,
        generated packets for every action of the corpus settings, the TCP
        payloads of the test capture, and the raw data of the unknown packets
        of `Display.log_file` logs. A log given with --log replaces the
        cases of that name; the cases of other logs are kept.

    script/corpus.py expected
        Write test/corpus/expected.jsonl: the output of the parser for every
        case of cases.jsonl.
"""
import argparse
import re
import sys
from pathlib import Path
from random import Random
from struct import pack

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# pylint: disable=wrong-import-position,wrong-import-order
from src.sniparinject.core.structs import REPEAT_TYPE, REST_SIZE, STRUCT_TYPES  # noqa: E402
from test.corpus_runner import (  # noqa: E402
    CASES,
    CORPUS,
    EXPECTED,
    SETTINGS,
    STAMP,
    read_jsonl,
    run_corpus,
    write_jsonl,
)

SYNTHETIC_SETTINGS = ('manaplus.yml', 'executable.yml')
PCAP = ROOT / 'test' / 'data' / 'executable' / 'capture.pcap'
PCAP_SETTINGS = 'executable.yml'
LOG_SETTINGS = 'manaplus.yml'
UNKNOWN_LINE = re.compile(r'^(HOST|NODE) \| ID 0x[0-9a-f]+ \|')
RAW_LINE = re.compile(r'^\s+\|-> ([0-9a-f]*)$')
# The shortest run of printable bytes that `anonymize` takes as text.
TEXT_RUN = 4


def structs_size(structs: list) -> tuple[int, int]:
    """
    Measure the structs of an action, like the parser does.

    :rtype: tuple[int, int]
    :return: The size of the fixed structs, and the size of one item of the
        `repeat` struct (0 without one).
    """
    fixed = 0
    item = 0
    for struct in structs:
        if str(struct.get('type')).lower() == REPEAT_TYPE:
            item, _ = structs_size(struct.get('structs') or [])
            continue
        if struct.get('size') == REST_SIZE:
            continue
        _, size = STRUCT_TYPES[struct['type'].lower()]
        fixed += size * max(int(struct.get('size') or 0), 1)

    return fixed, item


def action_cases(stem: str, side: str, packet_id: int, action: object) -> list[tuple[str, bytes]]:
    """
    Make packets for one action: edge values, random values, and broken ones.

    :rtype: list[tuple[str, bytes]]
    :return: The variant names and their data.
    """
    rng = Random(f'{stem}:{side}:{packet_id}')
    head = pack('<H', packet_id)
    if not isinstance(action, dict) or not action:
        return [('plain', head)]

    try:
        fixed, item = structs_size(action.get('structs') or [])
    except (AttributeError, KeyError, TypeError, ValueError):
        return [('random', head + rng.randbytes(8))]

    if not action.get('variable_length'):
        cases = [
            ('zero', head + bytes(fixed)),
            ('ff', head + b'\xff' * fixed),
            ('random-1', head + rng.randbytes(fixed)),
            ('random-2', head + rng.randbytes(fixed)),
        ]
        if fixed > 0:
            cases.append(('truncated', head + rng.randbytes(fixed - 1)))
        return cases

    extras = [0, 3, 8]
    if item:
        extras.append(item * 2 + 1)
    cases = [('zero', head + pack('<H', 4 + fixed) + bytes(fixed))]
    for extra in extras:
        body = rng.randbytes(fixed + extra)
        cases.append((f'extra-{extra}', head + pack('<H', 4 + len(body)) + body))
    cases.append(('length-too-big', head + pack('<H', 5 + fixed) + rng.randbytes(fixed)))
    return cases


def synthetic_cases() -> list[dict]:
    """
    Make packets for every action of the settings in SYNTHETIC_SETTINGS.

    Each side also gets cases with two packets in the same data.

    :rtype: list[dict]
    :return: The cases.
    """
    cases = []
    for name in SYNTHETIC_SETTINGS:
        stem = Path(name).stem
        settings = yaml.safe_load((SETTINGS / name).read_text(encoding='utf-8'))
        for side in ('host', 'node'):
            actions = (settings['Game'].get(side) or {}).get('actions') or {}
            first_packets = []
            for packet_id, action in actions.items():
                variants = action_cases(stem, side, packet_id, action)
                first_packets.append(variants[-1 if len(variants) == 1 else 2][1])
                for variant, data in variants:
                    cases.append({
                        'id': f'synthetic-{stem}-{side}-{packet_id:#06x}-{variant}',
                        'source': 'synthetic', 'settings': name,
                        'host': side == 'host', 'hex': data.hex(),
                    })
            for index in range(len(first_packets) - 1):
                cases.append({
                    'id': f'synthetic-{stem}-{side}-pair-{index}',
                    'source': 'synthetic', 'settings': name, 'host': side == 'host',
                    'hex': (first_packets[index] + first_packets[index + 1]).hex(),
                })

    return cases


def pcap_cases() -> list[dict]:
    """
    Take the TCP payloads of the test capture, in order and without repeats.

    :rtype: list[dict]
    :return: The cases.
    """
    # pylint: disable=import-outside-toplevel
    from scapy.layers.inet import TCP
    from scapy.packet import Raw
    from scapy.utils import rdpcap

    settings = yaml.safe_load((SETTINGS / PCAP_SETTINGS).read_text(encoding='utf-8'))
    port = int(settings['Server']['port'])
    cases: list[dict] = []
    seen = set()
    for packet in rdpcap(str(PCAP)):
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            continue
        host = packet[TCP].sport == port
        data = bytes(packet[Raw].load)
        if (host, data) in seen:
            continue
        seen.add((host, data))
        cases.append({
            'id': f'pcap-{PCAP.stem}-{len(cases)}', 'source': 'pcap',
            'settings': PCAP_SETTINGS, 'host': host, 'hex': data.hex(),
        })

    return cases


def anonymize(data: bytes) -> bytes:
    """
    Hide the text of a live session: names of players, chat, messages.

    Every run of TEXT_RUN printable bytes keeps its length, its punctuation
    and the case of its letters, but its letters become `x` and its digits
    `0`. The packet keeps its structure, so it parses the same way.

    :rtype: bytes
    :return: The data with the text hidden.
    """
    def hide(match: re.Match) -> bytes:
        text = re.sub(rb'[a-z]', b'x', match.group(0))
        text = re.sub(rb'[A-Z]', b'X', text)
        return re.sub(rb'[0-9]', b'0', text)

    return re.sub(rb'[\x20-\x7e]{%d,}' % TEXT_RUN, hide, data)


def log_cases(name: str, path: Path) -> list[dict]:
    """
    Take the raw data of the unknown packets of a `Display.log_file` log.

    The parser writes an unknown packet as a `HOST | ID ...` line followed
    by a `|-> <hex>` line with all the data it received.

    :rtype: list[dict]
    :return: The cases, in order and without repeats.
    """
    cases: list[dict] = []
    seen = set()
    side = None
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        line = STAMP.sub('', line)
        unknown = UNKNOWN_LINE.match(line)
        raw = RAW_LINE.match(line)
        if unknown:
            side = unknown.group(1)
        elif raw and side:
            data = anonymize(bytes.fromhex(raw.group(1))).hex()
            key = (side, data)
            if key not in seen:
                seen.add(key)
                cases.append({
                    'id': f'log-{name}-{len(cases)}', 'source': f'log:{name}',
                    'settings': LOG_SETTINGS, 'host': side == 'HOST', 'hex': data,
                })
            side = None
        else:
            side = None

    return cases


def write_cases(logs: list[str]) -> None:
    """
    Write cases.jsonl.

    :type logs: list[str]
    :param logs: `NAME=PATH` of the logs to read.
    """
    old_logs: dict[str, list[dict]] = {}
    if CASES.exists():
        for case in read_jsonl(CASES):
            if case['source'].startswith('log:'):
                old_logs.setdefault(case['source'][4:], []).append(case)

    for item in logs:
        name, path = item.split('=', 1)
        old_logs[name] = log_cases(name, Path(path).expanduser())

    hand = yaml.safe_load((CORPUS / 'hand.yml').read_text(encoding='utf-8'))
    cases = [{'id': f'hand-{case["id"]}', 'source': 'hand', 'settings': case['settings'],
              'host': case['host'], 'hex': case['hex']} for case in hand]
    cases += synthetic_cases() + pcap_cases()
    for name in sorted(old_logs):
        cases += old_logs[name]

    write_jsonl(CASES, cases)
    print(f'{CASES.relative_to(ROOT)}: {len(cases)} cases')


def write_expected() -> None:
    """
    Write expected.jsonl.
    """
    results = run_corpus(read_jsonl(CASES))
    write_jsonl(EXPECTED, results)
    print(f'{EXPECTED.relative_to(ROOT)}: {len(results)} results')


def main() -> None:
    """
    Read the command line.
    """
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    cases = commands.add_parser('cases', help='write cases.jsonl')
    cases.add_argument('--log', action='append', default=[], metavar='NAME=PATH',
                       help='a Display.log_file log with unknown packets')
    commands.add_parser('expected', help='write expected.jsonl')
    args = parser.parse_args()

    if args.command == 'cases':
        write_cases(args.log)
    else:
        write_expected()


if __name__ == '__main__':
    main()
