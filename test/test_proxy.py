#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Unit Test: the proxy forwards the bytes both ways and parses the packets.
"""
import asyncio
import re
import socket
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sniparinject import cli
from src.sniparinject.proxy import Direction, GameProxy

SETTINGS = """\
Server:
  ip: 127.0.0.1
  port: {port}

Proxy:
  listen: 127.0.0.1:15122

Game:
  node:
    actions:
      0x7d:
        title: Scenario change
  host:
    actions:
      0x80:
        title: NPC Monster Check
        structs:
          - name: ID
            type: unsigned int
            output:
              type: hex
              auto_zero_fill: Yes
"""


def strip_colors(text: str) -> str:
    """Remove the ANSI colors of the output."""
    return re.sub(r'\x1b\[[0-9;]*m', '', text)


def free_port() -> int:
    """A local TCP port that nothing listens on."""
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def write_settings(tmp_path: Path, port: int) -> str:
    settings = tmp_path / 'settings.yml'
    settings.write_text(SETTINGS.format(port=port), encoding='utf-8')
    return str(settings)


async def run_session(settings_path_for, client_steps):
    """
    Start a game server and the proxy, run the client steps through the
    proxy, and return what the server received.
    """
    received = bytearray()

    async def game_server(reader, writer):
        received.extend(await reader.readexactly(2))
        # The server answers with one packet split in two writes.
        writer.write(b'\x80\x00\x0f\x00')
        await writer.drain()
        await asyncio.sleep(0.01)
        writer.write(b'\x00\x00')
        await writer.drain()
        received.extend(await reader.read())
        writer.close()

    server = await asyncio.start_server(game_server, '127.0.0.1', 0)
    proxy = GameProxy(settings_path_for(server.sockets[0].getsockname()[1]))
    listener = await asyncio.start_server(proxy.handle, '127.0.0.1', 0)
    async with server, listener:
        reader, writer = await asyncio.open_connection(
            '127.0.0.1', listener.sockets[0].getsockname()[1])
        answer = await client_steps(reader, writer)
    return bytes(received), answer


class TestGameProxy:
    def test___init__(self, tmp_path: Path, capsys: pytest.CaptureFixture):
        proxy = GameProxy(write_settings(tmp_path, 5122))

        assert (proxy.listen_ip, proxy.listen_port) == ('127.0.0.1', 15122)
        assert (proxy.host_ip, proxy.host_port) == ('127.0.0.1', 5122)
        assert 'Listen:    127.0.0.1:15122' in capsys.readouterr().out

    def test_forward_and_parse(self, tmp_path: Path, capsys: pytest.CaptureFixture):
        async def client(reader, writer):
            writer.write(b'\x7d\x00')
            await writer.drain()
            answer = await reader.readexactly(6)
            writer.write(b'\x7d\x00')
            writer.write_eof()
            await reader.read()
            writer.close()
            return answer

        received, answer = asyncio.run(run_session(
            lambda port: write_settings(tmp_path, port), client))

        assert received == b'\x7d\x00\x7d\x00'
        assert answer == b'\x80\x00\x0f\x00\x00\x00'
        output = strip_colors(capsys.readouterr().out)
        assert output.count('--> Scenario change') == 2
        assert output.count('<-- NPC Monster Check | ID 0x0000000f') == 1

    def test_server_unreachable(self, tmp_path: Path, caplog: pytest.LogCaptureFixture):
        port = free_port()
        proxy = GameProxy(write_settings(tmp_path, port))

        async def session():
            listener = await asyncio.start_server(proxy.handle, '127.0.0.1', 0)
            async with listener:
                reader, writer = await asyncio.open_connection(
                    '127.0.0.1', listener.sockets[0].getsockname()[1])
                data = await reader.read()
                writer.close()
                return data

        assert asyncio.run(session()) == b''
        assert f'Proxy: can not connect to 127.0.0.1:{port}' in caplog.text

    @patch('src.sniparinject.proxy.asyncio.run')
    def test_start(self, mock_run: MagicMock, tmp_path: Path):
        proxy = GameProxy(write_settings(tmp_path, 5122))
        proxy.serve = MagicMock(return_value='serve')

        proxy.start()

        mock_run.assert_called_once_with('serve')

    @patch('src.sniparinject.proxy.asyncio.start_server', new_callable=AsyncMock)
    def test_serve(self, mock_start_server: AsyncMock, tmp_path: Path):
        proxy = GameProxy(write_settings(tmp_path, 5122))
        server = mock_start_server.return_value
        server.__aenter__ = AsyncMock(return_value=server)
        server.__aexit__ = AsyncMock(return_value=False)
        server.serve_forever = AsyncMock()

        asyncio.run(proxy.serve())

        mock_start_server.assert_awaited_once_with(proxy.handle, '127.0.0.1', 15122)
        server.serve_forever.assert_awaited_once_with()


class TestDirection:
    def test_pump_connection_error(self):
        writer = MagicMock()
        reader = MagicMock()
        reader.read = AsyncMock(side_effect=ConnectionResetError)

        asyncio.run(Direction('settings.yml', False, writer).pump(reader))

        writer.close.assert_called_once_with()

    @patch('src.sniparinject.proxy.Game')
    def test_parse_waits_for_complete_packets(self, mock_game: MagicMock):
        mock_game.complete_length.side_effect = [0, 6]
        direction = Direction('settings.yml', True, MagicMock())

        direction.parse(b'\x80\x00\x0f')
        mock_game.assert_not_called()
        direction.parse(b'\x00\x00\x00')

        mock_game.assert_called_once_with('settings.yml', True, b'\x80\x00\x0f\x00\x00\x00')
        assert direction.buffer == b''


class TestCliProxy:
    @patch('src.sniparinject.cli.GameProxy')
    def test_create_runner_proxy(self, mock_proxy: MagicMock, tmp_path: Path):
        settings = write_settings(tmp_path, 5122)

        assert cli.create_runner(settings) is mock_proxy.return_value
        mock_proxy.assert_called_once_with(settings)
