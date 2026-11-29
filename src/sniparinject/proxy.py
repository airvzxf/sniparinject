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
from .core.game import Game
from .core.settings import load_settings, parse_listen
from .network_sniffer import NetworkSniffer

READ_SIZE = 65536
logger = getLogger(__name__)


class Direction:
    """
    One direction of a proxied connection: the bytes read from one side are
    written to the other side as they arrive, and parsed once they make
    complete game packets.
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
                await self.writer.drain()
                self.parse(data)
        except ConnectionError:
            pass
        finally:
            self.writer.close()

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
        print()
        print('=== Proxy ===')
        print(f'Listen:    {self.listen_ip}:{self.listen_port}')
        print(f'Host IP:   {self.host_ip}')
        print(f'Host Port: {self.host_port}')
        print()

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
        await asyncio.gather(node.pump(client_reader), host.pump(server_reader))
