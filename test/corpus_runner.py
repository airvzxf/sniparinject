#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Run the reference corpus: the exact output of the parser for each case.

A case is a settings file, the side that sent the data and the data. Its
result is what the parser writes to the console (with the colors), the error
messages, the lines of the `Display.log_file` without their time stamp, and
how many bytes are complete packets. Another implementation of the parser
must give the same result for every case.
"""
import json
import logging
import re
import shutil
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from src.sniparinject.core.game import Game

CORPUS = Path(__file__).parent / 'corpus'
SETTINGS = CORPUS / 'settings'
CASES = CORPUS / 'cases.jsonl'
EXPECTED = CORPUS / 'expected.jsonl'
STAMP = re.compile(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} ', re.MULTILINE)


def read_jsonl(path: Path) -> list[dict]:
    """
    Read a file with one JSON object per line.

    :type path: Path
    :param path: The file.

    :rtype: list[dict]
    :return: The objects, in the order of the file.
    """
    with path.open(encoding='utf-8') as file:
        return [json.loads(line) for line in file if line.strip()]


def write_jsonl(path: Path, items: list[dict]) -> None:
    """
    Write one JSON object per line, with the non ASCII text escaped.

    :type path: Path
    :param path: The file.

    :type items: list[dict]
    :param items: The objects.

    :rtype: None
    :return: Nothing.
    """
    with path.open('w', encoding='utf-8') as file:
        for item in items:
            file.write(json.dumps(item, ensure_ascii=True) + '\n')


def run_case(settings_dir: Path, case: dict) -> dict:
    """
    Parse the data of one case and collect everything the parser writes.

    :type settings_dir: Path
    :param settings_dir: A folder with a copy of the corpus settings. The log
        files of the settings are written here.

    :type case: dict
    :param case: The case, with `id`, `settings`, `host` and `hex`.

    :rtype: dict
    :return: The result of the case.
    """
    for path in settings_dir.iterdir():
        if path.suffix != '.yml':
            path.unlink()

    settings = str(settings_dir / case['settings'])
    data = bytes.fromhex(case['hex'])
    stdout = StringIO()
    stderr = StringIO()
    handler = logging.StreamHandler(stderr)
    handler.setFormatter(logging.Formatter('%(message)s'))
    handler.setLevel(logging.WARNING)
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        with redirect_stdout(stdout):
            Game(settings, case['host'], data).start()
            complete_length = Game.complete_length(settings, case['host'], data)
    finally:
        root.removeHandler(handler)

    log = ''.join(STAMP.sub('', path.read_text(encoding='utf-8'))
                  for path in sorted(settings_dir.iterdir()) if path.suffix != '.yml')

    return {
        'id': case['id'],
        'stdout': stdout.getvalue(),
        'stderr': stderr.getvalue(),
        'log': log,
        'complete_length': complete_length,
    }


def run_corpus(cases: list[dict]) -> list[dict]:
    """
    Run every case against a copy of the corpus settings.

    :type cases: list[dict]
    :param cases: The cases.

    :rtype: list[dict]
    :return: The results, in the order of the cases.
    """
    with TemporaryDirectory() as folder:
        settings_dir = Path(folder)
        for path in SETTINGS.glob('*.yml'):
            shutil.copy2(path, settings_dir)

        return [run_case(settings_dir, case) for case in cases]
