#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Unit Test: build the packets of the Inject settings and send them with keys.
"""
import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pytest import mark, raises

from src.sniparinject.core.errors import SettingsError
from src.sniparinject.core.inject import Injection, build_injections, parse_keys
from src.sniparinject.core.settings import validate_settings
from src.sniparinject.keyboard import KeyboardListener, key_codes
from src.sniparinject.proxy import Direction, GameProxy

CODES = {'KEY_LEFTCTRL': 29, 'KEY_RIGHTCTRL': 97, 'KEY_1': 2, 'KEY_2': 3, 'KEY_A': 30,
         'KEY_ENTER': 28, 'KEY_LEFTSHIFT': 42}


def game_settings(inject) -> dict:
    return {
        'Server': {'ip': '127.0.0.1', 'port': 5122},
        'Proxy': None,
        'Game': {
            'node': {'actions': {
                0x89: {'structs': [{'name': 'Target', 'type': 'unsigned int'},
                                   {'name': 'Action', 'type': 'unsigned char'}]},
                0x8c: {'variable_length': True,
                       'structs': [{'name': 'Text', 'type': 'chars', 'size': 3}]},
                0x7d: None,
                0x90: {'structs': [{'name': 'Points', 'type': 'short', 'size': 2}]},
            }},
            'host': {'actions': {0x80: {'structs': [{'name': 'ID', 'type': 'unsigned int'}]}}},
        },
        'Inject': inject,
    }


class TestBuildInjections:
    def test_without_inject(self):
        assert not build_injections({'Game': {}})

    def test_packets(self):
        injections = build_injections(game_settings({'keys': {
            'rightctrl+1': {'side': 'node', 'packet': 0x89, 'values': [0x0f, 7]},
            'rightctrl+2': {'side': 'node', 'packet': 0x8c, 'values': ['hi!']},
            'rightctrl+3': {'side': 'node', 'packet': 0x7d},
            'rightctrl+4': {'side': 'node', 'packet': 0x90, 'values': [[1, -1]]},
            'f5': {'side': 'host', 'raw': '80 00 0f 00 00 00'},
        }}))

        assert injections == [
            Injection('rightctrl+1', 'node', bytes.fromhex('8900 0f000000 07')),
            Injection('rightctrl+2', 'node', bytes.fromhex('8c00 0700') + b'hi!'),
            Injection('rightctrl+3', 'node', bytes.fromhex('7d00')),
            Injection('rightctrl+4', 'node', bytes.fromhex('9000 0100 ffff')),
            Injection('f5', 'host', bytes.fromhex('80000f000000')),
        ]

    @mark.parametrize('inject, problem', [
        ([], 'Inject must be a mapping.'),
        ({'keys': {}}, 'Inject.keys must be a mapping'),
        ({'device': 3, 'keys': {'f5': {'side': 'host', 'raw': '00'}}}, 'Inject.device `3`'),
        ({'keys': {'a++b': {'side': 'host', 'raw': '00'}}}, 'Inject.keys `a++b`'),
        ({'keys': {'f5': 'raw'}}, 'Inject.keys.f5 must be a mapping.'),
        ({'keys': {'f5': {'side': 'up', 'raw': '00'}}}, 'side `up` must be node or host'),
        ({'keys': {'f5': {'side': 'host'}}}, 'needs `raw` or `packet`, not both'),
        ({'keys': {'f5': {'side': 'host', 'raw': 'zz'}}}, 'raw `zz` must be hexadecimal'),
        ({'keys': {'f5': {'side': 'host', 'packet': 0x89}}}, 'is not an action of Game.host'),
        ({'keys': {'f5': {'side': 'node', 'packet': 0x89, 'values': [1]}}},
         'must be a list with 2 values'),
        ({'keys': {'f5': {'side': 'node', 'packet': 0x89, 'values': [-1, 7]}}},
         'do not fit the structs of the action 0x89'),
    ])
    def test_problem(self, inject, problem):
        with raises(ValueError) as error:
            build_injections(game_settings(inject))

        assert problem in str(error.value)

    def test_unknown_struct_type(self):
        settings = game_settings({'keys': {'f5': {'side': 'host', 'packet': 0x80,
                                                  'values': [1]}}})
        settings['Game']['host']['actions'][0x80]['structs'][0]['type'] = 'word'

        with raises(ValueError) as error:
            build_injections(settings)

        assert 'The struct type `word` is not known.' in str(error.value)

    def test_parse_keys(self):
        assert parse_keys('RightCtrl + 1') == ['rightctrl', '1']
        assert parse_keys(5) == ['5']
        with raises(ValueError):
            parse_keys(True)


class TestValidateInject:
    def test_valid(self):
        validate_settings(game_settings({'keys': {'f5': {'side': 'host', 'raw': '00'}}}))

    def test_needs_proxy(self):
        settings = game_settings({'keys': {'f5': {'side': 'up', 'raw': '00'}}})
        del settings['Proxy']

        with raises(SettingsError) as error:
            validate_settings(settings)

        assert 'Inject needs the Proxy settings' in str(error.value)
        assert 'side `up` must be node or host' in str(error.value)


class TestKeyboardListener:
    def listener(self, keys: str = 'rightctrl+1') -> tuple[KeyboardListener, list[Injection]]:
        sent: list[Injection] = []
        injection = Injection(keys, 'node', b'\x7d\x00')
        return KeyboardListener([injection], None, sent.append, CODES), sent

    def test_key_codes(self):
        assert key_codes('ctrl', CODES) == {29, 97}
        assert key_codes('1', CODES) == {2}
        with raises(SettingsError) as error:
            key_codes('nokey', CODES)
        assert 'the key `nokey` is not known' in str(error.value)

    def test_combination(self):
        listener, sent = self.listener()

        listener.handle_event(1, 2, 1)
        assert not sent
        listener.handle_event(1, 97, 1)
        listener.handle_event(1, 2, 1)
        listener.handle_event(1, 2, 2)
        listener.handle_event(4, 2, 1)
        assert len(sent) == 1
        listener.handle_event(1, 97, 0)
        listener.handle_event(1, 2, 1)
        assert len(sent) == 1

    def test_either_side(self):
        listener, sent = self.listener('ctrl+1')

        listener.handle_event(1, 29, 1)
        listener.handle_event(1, 2, 1)

        assert len(sent) == 1

    def test_start(self):
        listener, _ = self.listener()
        with patch('src.sniparinject.keyboard.Thread') as mock_thread:
            listener.start()

        mock_thread.assert_called_once_with(target=listener.run, name='keyboard', daemon=True)
        mock_thread.return_value.start.assert_called_once_with()

    def test_run_without_evdev(self, caplog: pytest.LogCaptureFixture):
        listener, _ = self.listener()
        with patch.dict('sys.modules', {'evdev': None}):
            listener.run()

        assert 'install the evdev package' in caplog.text

    @staticmethod
    def fake_evdev(devices: dict) -> SimpleNamespace:
        def input_device(path):
            device = devices[path]
            if isinstance(device, Exception):
                raise device
            return device
        return SimpleNamespace(InputDevice=input_device,
                               ecodes=SimpleNamespace(KEY_A=30, KEY_ENTER=28))

    def test_open_no_permission(self, caplog: pytest.LogCaptureFixture):
        listener, _ = self.listener()
        evdev = self.fake_evdev({'/dev/input/event0': PermissionError(),
                                 '/dev/input/event1': OSError('busy')})
        with patch('src.sniparinject.keyboard.glob',
                   return_value=['/dev/input/event1', '/dev/input/event0']):
            assert listener._open_devices(evdev) == []

        assert 'can not open /dev/input/event1: busy' in caplog.text
        assert 'no permission to read /dev/input/event0' in caplog.text

    def test_open_keyboards(self, caplog: pytest.LogCaptureFixture):
        listener, _ = self.listener()
        keyboard = MagicMock(path='/dev/input/event0')
        keyboard.capabilities.return_value = {1: [28, 30]}
        mouse = MagicMock(path='/dev/input/event1')
        mouse.capabilities.return_value = {1: [272]}
        evdev = self.fake_evdev({'/dev/input/event0': keyboard, '/dev/input/event1': mouse})

        with patch('src.sniparinject.keyboard.glob', return_value=['/dev/input/event1']):
            assert listener._open_devices(evdev) == []
        assert 'no keyboard found' in caplog.text
        mouse.close.assert_called_once_with()

        listener.device = '/dev/input/event1'
        assert listener._open_devices(evdev) == [mouse]

    def test_run_reads_until_device_is_gone(self, caplog: pytest.LogCaptureFixture,
                                           capsys: pytest.CaptureFixture):
        listener, sent = self.listener()
        device = MagicMock(path='/dev/input/event0')
        event = SimpleNamespace
        device.read.side_effect = [[event(type=1, code=97, value=1), event(type=1, code=2, value=1)],
                                   OSError('gone')]
        evdev = SimpleNamespace(InputDevice=MagicMock(return_value=device), ecodes=None)
        listener.device = '/dev/input/event0'

        with patch.dict('sys.modules', {'evdev': evdev}), \
                patch('src.sniparinject.keyboard.selectors.DefaultSelector') as mock_selector:
            selector = mock_selector.return_value.__enter__.return_value
            selector.get_map.side_effect = [True, True, False]
            selector.select.return_value = [(SimpleNamespace(fileobj=device), 1)]
            listener.run()

        assert len(sent) == 1
        selector.unregister.assert_called_once_with(device)
        assert 'the device /dev/input/event0 is gone' in caplog.text
        assert 'reading the keys of /dev/input/event0' in capsys.readouterr().out

    def test_run_without_devices(self):
        listener, _ = self.listener()
        evdev = SimpleNamespace()
        with patch.dict('sys.modules', {'evdev': evdev}), \
                patch.object(listener, '_open_devices', return_value=[]), \
                patch('src.sniparinject.keyboard.selectors.DefaultSelector') as mock_selector:
            listener.run()

        mock_selector.assert_not_called()


class TestDirectionInject:
    def test_inject_now(self):
        writer = MagicMock()
        Direction('settings.yml', False, writer).inject(b'\x7d\x00')

        writer.write.assert_called_once_with(b'\x7d\x00')

    @patch('src.sniparinject.proxy.Game')
    def test_inject_waits_for_packet_boundary(self, mock_game: MagicMock):
        mock_game.complete_length.side_effect = [0, 6]
        writer = MagicMock()
        writer.drain = MagicMock(side_effect=lambda: asyncio.sleep(0))
        reader = MagicMock()
        direction = Direction('settings.yml', True, writer)

        async def read(_size):
            if reader.calls == 1:
                direction.inject(b'\x7d\x00')
            reader.calls += 1
            return [b'\x80\x00\x0f', b'\x00\x00\x00', b''][reader.calls - 1]
        reader.calls = 0
        reader.read = read

        asyncio.run(direction.pump(reader))

        writes = [call.args[0] for call in writer.write.call_args_list]
        assert writes == [b'\x80\x00\x0f', b'\x00\x00\x00', b'\x7d\x00']


SETTINGS = """\
Server:
  ip: 127.0.0.1
  port: 5122
Proxy:
Inject:
  keys:
    rightctrl+1:
      side: node
      raw: 7d 00
Game:
  node:
    actions:
      0x7d:
        title: Scenario change
"""


class TestGameProxyInject:
    def proxy(self, tmp_path: Path, extra: str = '') -> GameProxy:
        settings = tmp_path / 'settings.yml'
        settings.write_text(SETTINGS + extra, encoding='utf-8')
        return GameProxy(str(settings))

    def test_keyboard(self, tmp_path: Path, capsys: pytest.CaptureFixture):
        proxy = self.proxy(tmp_path)

        assert isinstance(proxy.keyboard, KeyboardListener)
        assert 'rightctrl+1 -> node 7d 00' in capsys.readouterr().out

    def test_keyboard_without_evdev(self, tmp_path: Path, caplog: pytest.LogCaptureFixture):
        with patch.dict('sys.modules', {'evdev': None}):
            assert self.proxy(tmp_path).keyboard is None

        assert 'install the evdev package' in caplog.text

    def test_inject(self, tmp_path: Path, capsys: pytest.CaptureFixture):
        proxy = self.proxy(tmp_path, 'Display:\n  log_file: out.log\n')
        injection = proxy.keyboard.combinations[0][2]

        proxy.inject(injection)
        assert 'rightctrl+1 -> no connection' in capsys.readouterr().out

        proxy.directions['node'] = MagicMock()
        proxy.inject(injection)
        proxy.directions['node'].inject.assert_called_once_with(b'\x7d\x00')
        assert 'rightctrl+1 -> node 7d 00' in capsys.readouterr().out

        lines = (tmp_path / 'out.log').read_text(encoding='utf-8').splitlines()
        assert [line.split(' ', 2)[2] for line in lines] == [
            'Inject: rightctrl+1 -> no connection to send the packet.',
            'Inject: rightctrl+1 -> node 7d 00',
        ]

    def test_newer_connection_keeps_its_directions(self, tmp_path: Path):
        proxy = self.proxy(tmp_path)
        newer = {'node': MagicMock(), 'host': MagicMock()}

        async def pump(_direction, _reader):
            proxy.directions.update(newer)

        with patch('src.sniparinject.proxy.asyncio.open_connection', new_callable=AsyncMock,
                   return_value=(MagicMock(), MagicMock())), \
                patch.object(Direction, 'pump', pump):
            asyncio.run(proxy.handle(MagicMock(), MagicMock()))

        assert proxy.directions == newer

    def test_serve_starts_keyboard(self, tmp_path: Path):
        proxy = self.proxy(tmp_path)
        proxy.keyboard = MagicMock()

        async def serve():
            with patch('src.sniparinject.proxy.asyncio.start_server',
                       new_callable=AsyncMock) as mock_start:
                server = mock_start.return_value
                server.__aenter__ = AsyncMock(return_value=server)
                server.__aexit__ = AsyncMock(return_value=False)
                server.serve_forever = AsyncMock()
                await proxy.serve()
            with patch.object(proxy, 'inject') as mock_inject:
                proxy.keyboard.on_inject('injection')
                await asyncio.sleep(0)
            return mock_inject

        mock_inject = asyncio.run(serve())

        proxy.keyboard.start.assert_called_once_with()
        mock_inject.assert_called_once_with('injection')
