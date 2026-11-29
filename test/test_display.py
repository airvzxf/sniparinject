#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Unit Test.
"""
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

from pytest import mark

from src.sniparinject.core.display import is_shown, log, resolve_path, show, strip_style

STAMP = r'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} '
COLORED = '\x1b[00;93;44m<-- Being name\x1b[0m\x1b[00;30;44m |\x1b[0m'


def write_settings(tmp_path: Path, display: str) -> str:
    settings = tmp_path / 'settings.yml'
    settings.write_text(f'Server: {{}}\nGame: {{host: {{}}}}\n{display}', encoding='utf-8')
    return str(settings)


class TestDisplay:
    def test_strip_style(self):
        assert strip_style(COLORED) == '<-- Being name |'

    @mark.parametrize('include, exclude, expected', [
        (None, None, True),
        ([], [], True),
        (['Being'], None, True),
        (['Tick', 'Being'], None, True),
        (['Tick'], None, False),
        ('^<-- ', None, True),
        (None, ['name'], False),
        (['Being'], ['name'], False),
        (None, ['Tick'], True),
    ])
    def test_is_shown(self, include, exclude, expected):
        assert is_shown('<-- Being name |', include, exclude) is expected

    @patch('src.sniparinject.core.display.logger')
    def test_is_shown_bad_pattern(self, mock_logger: MagicMock):
        assert is_shown('<-- Being name |', ['('], None) is True
        mock_logger.error.assert_called_once()

    def test_resolve_path(self):
        assert resolve_path('/a/settings.yml', 'out.log') == Path('/a/out.log')
        assert resolve_path('/a/settings.yml', '/b/out.log') == Path('/b/out.log')

    @patch('builtins.print')
    def test_show_without_settings(self, mock_print: MagicMock):
        show('/not/a/file.yml', COLORED)
        mock_print.assert_called_once_with(COLORED)

    @patch('builtins.print')
    def test_show_filtered_and_logged(self, mock_print: MagicMock, tmp_path: Path):
        settings = write_settings(tmp_path, 'Display:\n  exclude: [Tick]\n  log_file: out.log\n')

        show(settings, COLORED)
        show(settings, '--> Tick |')

        mock_print.assert_called_once_with(COLORED)
        text = (tmp_path / 'out.log').read_text(encoding='utf-8')
        assert re.fullmatch(f'{STAMP}<-- Being name \\|\n{STAMP}--> Tick \\|\n', text)

    def test_log_stamps_every_line(self, tmp_path: Path):
        settings = write_settings(tmp_path, 'Display:\n  log_file: out.log\n')

        log(settings, 'HOST | ID 0x88 | 00\n     |-> 880000')

        text = (tmp_path / 'out.log').read_text(encoding='utf-8')
        assert re.fullmatch(f'{STAMP}HOST \\| ID 0x88 \\| 00\n{STAMP}     \\|-> 880000\n', text)

    def test_log_without_log_file(self, tmp_path: Path):
        log(write_settings(tmp_path, ''), 'Inject: rightctrl+1')

        assert list(tmp_path.iterdir()) == [tmp_path / 'settings.yml']

    @patch('src.sniparinject.core.display.logger')
    @patch('builtins.print')
    def test_show_log_error(self, mock_print: MagicMock, mock_logger: MagicMock, tmp_path: Path):
        settings = write_settings(tmp_path, 'Display:\n  log_file: missing/out.log\n')

        show(settings, COLORED)

        mock_print.assert_called_once_with(COLORED)
        mock_logger.error.assert_called_once()
