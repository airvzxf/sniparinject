#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Unit Test.
"""
from collections import Counter
from pathlib import Path

from .corpus_runner import CASES, EXPECTED, read_jsonl, run_corpus, write_jsonl


class TestCorpus:
    def test_write_and_read_jsonl(self, tmp_path: Path) -> None:
        path = tmp_path / 'items.jsonl'
        items = [{'id': 'a', 'stdout': '\x1b[00;93;44mé\x1b[0m\n'}, {'id': 'b'}]

        write_jsonl(path, items)

        assert path.read_text(encoding='utf-8').count('\n') == 2
        assert '\\u001b' in path.read_text(encoding='utf-8')
        assert read_jsonl(path) == items

    def test_cases_have_unique_ids(self) -> None:
        ids = Counter(case['id'] for case in read_jsonl(CASES))

        assert [case_id for case_id, count in ids.items() if count > 1] == []

    def test_expected_output_is_current(self) -> None:
        expected = read_jsonl(EXPECTED)
        actual = run_corpus(read_jsonl(CASES))

        assert [result['id'] for result in actual] == [result['id'] for result in expected]
        changed = [result['id'] for result, old in zip(actual, expected, strict=True)
                   if result != old]
        assert changed == [], 'Run `script/corpus.py expected` after a change of the output.'
