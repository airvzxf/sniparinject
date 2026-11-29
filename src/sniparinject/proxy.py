#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Forward the connections of the game client to the server and parse the
packets that pass through.
"""
import asyncio
from asyncio import StreamReader, StreamWriter
from logging import getLogger

# pylint: disable=import-error
from .core.display import log
from .core.game import Game
from .core.inject import Injection, build_injections
from .core.settings import load_settings, parse_listen
from .keyboard import KeyboardListener
from .network_sniffer import NetworkSniffer

READ_SIZE = 65536
logger = getLogger(__name__)


class Direction:
    """
    One direction of a proxied connection: the bytes read from one side are
    written to the other side as they arrive, and parsed once they make
    complete game packets. Injected packets go between two game packets.
    """

    def __init__(self, settings_path: str, is_host: bool, writer: StreamWriter) -> None:
        """
        Start one direction of a connection.

        :type settings_path: str
        :param settings_path: The path of the YAML file with settings.

        :type is_host: bool
        :param is_host: Are these bytes sent by the host (the server)?

        :type writer: StreamWriter
        :param writer: The side that receives the bytes.

        :rtype: None
        :return: Nothing.
        """
        self.settings_path = settings_path
        self.is_host = is_host
        self.writer = writer
        self.buffer = b''
        self.pending: list[bytes] = []

    async def pump(self, reader: StreamReader) -> None:
        """
        Copy the bytes from the reader to the writer until the reader ends,
        then end the writer too.

        :type reader: StreamReader
        :param reader: The side that sends the bytes.

        :rtype: None
        :return: Nothing.
        """
        try:
            while data := await reader.read(READ_SIZE):
                self.writer.write(data)
                self.parse(data)
                if self.pending and not self.buffer:
                    self.writer.write(b''.join(self.pending))
                    self.pending.clear()
                await self.writer.drain()
        except ConnectionError:
            pass
        finally:
            self.writer.close()

    def inject(self, data: bytes) -> None:
        """
        Send a packet to the writer. When the forwarded bytes end in the middle
        of a game packet, the packet waits until that game packet is complete,
        so the real traffic is never delayed or split.

        :type data: bytes
        :param data: The bytes of the packet.

        :rtype: None
        :return: Nothing.
        """
        if self.buffer:
            self.pending.append(data)
        else:
            self.writer.write(data)

    def parse(self, data: bytes) -> None:
        """
        Add the bytes to the buffer and print its complete game packets. An
        incomplete packet at the end waits for the next bytes.

        :type data: bytes
        :param data: The bytes that were forwarded.

        :rtype: None
        :return: Nothing.
        """
        self.buffer += data
        size = Game.complete_length(self.settings_path, self.is_host, self.buffer)
        packets, self.buffer = self.buffer[:size], self.buffer[size:]
        if packets:
            Game(self.settings_path, self.is_host, packets).start()


class GameProxy:
    """
    Listen for the game client and forward each connection to the server.
    """

    def __init__(self, settings_path: str) -> None:
        """
        Read and check the settings of the proxy.

        :type settings_path: str
        :param settings_path: The path of the YAML file with settings.

        :rtype: None
        :return: Nothing.
        """
        self.settings_path = settings_path
        settings = load_settings(settings_path)

        self.listen_ip, self.listen_port = parse_listen((settings.get('Proxy') or {}).get('listen'))
        server = settings['Server']
        self.host_ip = str(server['ip'])
        self.host_port = NetworkSniffer.parse_port(server['port'])
        self.directions: dict[str, Direction] = {}
        print()
        print('=== Proxy ===')
        print(f'Listen:    {self.listen_ip}:{self.listen_port}')
        print(f'Host IP:   {self.host_ip}')
        print(f'Host Port: {self.host_port}')
        print()
        self.keyboard = self._create_keyboard(settings)

    def start(self) -> None:
        """
        Start the proxy and serve until it is stopped.

        :rtype: None
        :return: Nothing.
        """
        asyncio.run(self.serve())

    async def serve(self) -> None:
        """
        Listen and serve the connections forever.

        :rtype: None
        :return: Nothing.
        """
        server = await asyncio.start_server(self.handle, self.listen_ip, self.listen_port)
        if self.keyboard:
            loop = asyncio.get_running_loop()

            def on_inject(injection: Injection) -> None:
                loop.call_soon_threadsafe(self.inject, injection)

            self.keyboard.on_inject = on_inject
            self.keyboard.start()
        async with server:
            await server.serve_forever()

    async def handle(self, client_reader: StreamReader, client_writer: StreamWriter) -> None:
        """
        Connect a new client to the server and copy the bytes both ways until
        both directions end. When the server can not be reached the client
        connection is closed.

        :type client_reader: StreamReader
        :param client_reader: The bytes sent by the client.

        :type client_writer: StreamWriter
        :param client_writer: The bytes sent to the client.

        :rtype: None
        :return: Nothing.
        """
        try:
            server_reader, server_writer = await asyncio.open_connection(
                self.host_ip, self.host_port)
        except OSError as error:
            logger.error('Proxy: can not connect to %s:%s: %s', self.host_ip, self.host_port, error)
            client_writer.close()
            return

        node = Direction(self.settings_path, False, server_writer)
        host = Direction(self.settings_path, True, client_writer)
        self.directions.update(node=node, host=host)
        try:
            await asyncio.gather(node.pump(client_reader), host.pump(server_reader))
        finally:
            if self.directions.get('node') is node:
                self.directions.clear()

    def inject(self, injection: Injection) -> None:
        """
        Send the packet of an injection on the newest connection: a `node`
        packet to the server, a `host` packet to the client.

        :type injection: Injection
        :param injection: The key combination and its packet.

        :rtype: None
        :return: Nothing.
        """
        direction = self.directions.get(injection.side)
        if direction is None:
            self._report(f'Inject: {injection.keys} -> no connection to send the packet.')
            return

        self._report(f'Inject: {injection}')
        direction.inject(injection.data)

    def _report(self, message: str) -> None:
        """
        Print a message on the console and append it to the log file.

        :type message: str
        :param message: The plain message.

        :rtype: None
        :return: Nothing.
        """
        print(message)
        log(self.settings_path, message)

    def _create_keyboard(self, settings: dict) -> KeyboardListener | None:
        """
        Prepare the keyboard of the `Inject` settings.

        :type settings: dict
        :param settings: The checked settings.

        :rtype: KeyboardListener | None
        :return: The keyboard, or None without `Inject` or without evdev.
        """
        injections = build_injections(settings)
        if not injections:
            return None
        try:
            # pylint: disable=import-outside-toplevel
            from evdev import ecodes
        except ImportError:
            logger.error('Inject: the keys can not be read, install the evdev package.')
            return None

        device = settings['Inject'].get('device')
        print('=== Inject ===')
        for injection in injections:
            print(injection)
        print()
        return KeyboardListener(injections, device, self.inject, ecodes.ecodes)
