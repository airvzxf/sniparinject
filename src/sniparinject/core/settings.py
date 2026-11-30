#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Given a YAML file it get the settings and return a dictionary with them.
"""
import re
from os import stat
from typing import Any, ClassVar

from yaml import safe_load

# pylint: disable=import-error
from .errors import SettingsError
from .inject import build_injections
from .structs import REPEAT_TYPE, REST_SIZE, STRUCT_TYPES

PROTOCOLS = ('tcp', 'udp')
OUTPUT_SIZES = ('zero_fill', 'fill', 'fill_left')
DEFAULT_LISTEN = ('127.0.0.1', 15122)


# pylint: disable=too-few-public-methods
class Settings:
    """
    Parse the configuration file and return the settings.

    The parsed settings are cached by file path and modification time, so
    the file is parsed again only after it changes on disk.
    """

    _cache: ClassVar[dict[str, tuple[int, dict]]] = {}

    def __init__(self, config_file: str) -> None:
        """
        Parse the configuration file and return the settings.

        :type config_file: str
        :param config_file: Configuration file in YAML format.

        :rtype: None
        :return: Nothing.
        """
        self.config_file = config_file

    def get_dictionary(self) -> dict:
        """
        Return the settings as a Python's dictionary.

        :rtype: dict
        :return: The settings for Python usage.
        """
        modified_time = self._get_modified_time()
        cached = Settings._cache.get(self.config_file)
        if modified_time is not None and cached and cached[0] == modified_time:
            return cached[1]

        with open(self.config_file, encoding='utf-8') as file:
            settings = safe_load(file)

        if not settings:
            raise ValueError(f'Error: Not found settings in the file `{self.config_file}`.')

        if modified_time is not None:
            Settings._cache[self.config_file] = (modified_time, settings)

        return settings

    def _get_modified_time(self) -> int | None:
        """
        Return the modification time of the configuration file.

        :rtype: int | None
        :return: The modification time in nanoseconds, or None if it is unknown.
        """
        try:
            return stat(self.config_file).st_mtime_ns
        except OSError:
            return None


def load_settings(settings_path: str) -> dict:
    """
    Read the settings file, print it, and check it.

    :type settings_path: str
    :param settings_path: The path of the YAML file with settings.

    :rtype: dict
    :return: The checked settings.
    """
    print()
    print('=== Settings ===')
    settings = Settings(settings_path).get_dictionary()
    print(settings)
    validate_settings(settings)
    return settings


def validate_settings(settings: Any) -> None:
    """
    Check that the settings have the shape the sniffer and the parser need.

    All the problems are collected, so one run shows every mistake in the
    file. Unknown keys are allowed, for example YAML anchors.

    :type settings: Any
    :param settings: The settings read from the YAML file.

    :rtype: None
    :return: Nothing.

    :raises SettingsError: When the settings have one or more problems.
    """
    problems: list[str] = []
    if not isinstance(settings, dict):
        raise SettingsError('The settings must be a mapping.')

    _check_mapping(settings, 'Network', problems, required=False)
    _check_display(_check_mapping(settings, 'Display', problems, required=False), problems)
    server = _check_mapping(settings, 'Server', problems, required=True)
    protocol = server.get('protocol')
    if protocol is not None and str(protocol).lower() not in PROTOCOLS:
        known = ', '.join(PROTOCOLS)
        problems.append(f'Server.protocol `{protocol}` is not one of {known}.')

    _check_proxy(settings, server, problems)
    _check_inject(settings, problems)
    game = _check_mapping(settings, 'Game', problems, required=True)
    if 'Game' in settings and not game.get('host') and not game.get('node'):
        problems.append('Game needs the `host` or the `node` settings.')
    for request in ('host', 'node'):
        side = _check_mapping(game, request, problems, required=False, path='Game')
        actions = _check_mapping(side, 'actions', problems, required=False,
                                 path=f'Game.{request}')
        for packet_id, action in actions.items():
            _check_action(f'Game.{request}.actions.{packet_id}', packet_id, action, problems)

    if problems:
        raise SettingsError('The settings are not valid:\n  - ' + '\n  - '.join(problems))


def parse_listen(listen: Any) -> tuple[str, int]:
    """
    Read the address where the proxy listens.

    :type listen: Any
    :param listen: `address:port`, `:port`, a port number, or None.

    :rtype: tuple[str, int]
    :return: The address and the port. The address is 127.0.0.1 when it is
             missing, and None gives 127.0.0.1:15122.

    :raises ValueError: When the value is not an address and a port.
    """
    if listen is None:
        return DEFAULT_LISTEN

    host, separator, port = str(listen).rpartition(':')
    if not separator:
        host = ''
    host = host.strip('[]') or DEFAULT_LISTEN[0]
    if isinstance(listen, bool) or not port.strip().isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(f'Proxy.listen `{listen}` must be `address:port` with a port'
                         ' from 1 to 65535.')

    return host, int(port)


def _check_proxy(settings: dict, server: dict, problems: list[str]) -> None:
    """
    Check the `Proxy` settings. The proxy forwards the connections to the
    server, so it needs its address and port, and it only works with TCP.

    :type settings: dict
    :param settings: All the settings.

    :type server: dict
    :param server: The `Server` settings.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :rtype: None
    :return: Nothing.
    """
    if 'Proxy' not in settings:
        return

    proxy = settings['Proxy']
    if proxy is None:
        proxy = {}
    if not isinstance(proxy, dict):
        problems.append('Proxy must be a mapping.')
        return

    try:
        parse_listen(proxy.get('listen'))
    except ValueError as error:
        problems.append(str(error))

    for key in ('ip', 'port'):
        if not server.get(key):
            problems.append(f'Proxy needs Server.{key}, the server it connects to.')
    if str(server.get('protocol') or 'tcp').lower() != 'tcp':
        problems.append('Proxy only works with Server.protocol `tcp`.')


def _check_inject(settings: dict, problems: list[str]) -> None:
    """
    Check the `Inject` settings. The packets are sent through the proxy, so
    they need the `Proxy` settings, and each packet must be possible to build.

    :type settings: dict
    :param settings: All the settings.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :rtype: None
    :return: Nothing.
    """
    if 'Inject' not in settings:
        return

    if 'Proxy' not in settings:
        problems.append('Inject needs the Proxy settings, the packets are sent through it.')
    try:
        build_injections(settings)
    except ValueError as error:
        problems.extend(str(error).splitlines())


def _check_display(display: dict, problems: list[str]) -> None:
    """
    Check the filters and the log file of the `Display` settings.

    :type display: dict
    :param display: The `Display` settings.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :rtype: None
    :return: Nothing.
    """
    for key in ('include', 'exclude'):
        patterns = display.get(key)
        if patterns is None:
            continue
        if not isinstance(patterns, list):
            patterns = [patterns]
        for pattern in patterns:
            if not isinstance(pattern, str):
                problems.append(f'Display.{key} `{pattern}` must be text.')
                continue
            try:
                re.compile(pattern)
            except re.error as error:
                problems.append(f'Display.{key} `{pattern}` is not a valid regular'
                                f' expression: {error}.')

    log_file = display.get('log_file')
    if log_file is not None and not isinstance(log_file, str):
        problems.append(f'Display.log_file `{log_file}` must be a path.')


def _check_mapping(parent: dict, key: str, problems: list[str],
                   required: bool, path: str = '') -> dict:
    """
    Check that a key of the settings is a mapping.

    :type parent: dict
    :param parent: The settings that hold the key.

    :type key: str
    :param key: The key to check.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :type required: bool
    :param required: Is it a problem when the key is missing?

    :type path: str
    :param path: The location of the parent, for the messages.

    :rtype: dict
    :return: The mapping, or an empty one when it is missing or not valid.
    """
    name = f'{path}.{key}' if path else key
    value = parent.get(key)
    if value is None:
        if required:
            problems.append(f'{name} is missing.')
        return {}

    if not isinstance(value, dict):
        problems.append(f'{name} must be a mapping.')
        return {}

    return value


def _check_action(name: str, packet_id: Any, action: Any, problems: list[str]) -> None:
    """
    Check one action of the settings and its structs.

    :type name: str
    :param name: The location of the action, for the messages.

    :type packet_id: Any
    :param packet_id: The key of the action, which is the packet id.

    :type action: Any
    :param action: The properties of the action.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :rtype: None
    :return: Nothing.
    """
    if not isinstance(packet_id, int) or isinstance(packet_id, bool):
        problems.append(f'{name}: the packet id must be a number, for example 0x7e.')
    if action is None:
        return
    if not isinstance(action, dict):
        problems.append(f'{name} must be a mapping.')
        return

    structs = action.get('structs')
    if structs is None:
        return
    if not isinstance(structs, list):
        problems.append(f'{name}.structs must be a list.')
        return

    for index, struct in enumerate(structs):
        location = f'{name}.structs[{index}]'
        _check_struct(location, struct, problems, allow_repeat=True)
        if not isinstance(struct, dict):
            continue
        if _is_repeat(struct):
            _check_repeat_struct(location, struct, problems)
        if struct.get('size') == REST_SIZE:
            _check_rest_struct(location, struct, problems,
                               bool(action.get('variable_length')),
                               index == len(structs) - 1)


def _is_repeat(struct: dict) -> bool:
    """
    Check if the struct has the type `repeat`.

    :type struct: dict
    :param struct: The properties of the struct.

    :rtype: bool
    :return: True when the struct type is `repeat`.
    """
    struct_type = struct.get('type')
    return isinstance(struct_type, str) and struct_type.lower() == REPEAT_TYPE


def _check_repeat_struct(name: str, struct: dict, problems: list[str]) -> None:
    """
    Check a struct with the type `repeat`, whose structs are one item of a list.

    :type name: str
    :param name: The location of the struct, for the messages.

    :type struct: dict
    :param struct: The properties of the struct.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :rtype: None
    :return: Nothing.
    """
    if struct.get('size') != REST_SIZE:
        problems.append(f'{name}.type `{REPEAT_TYPE}` needs `size: {REST_SIZE}`.')

    items = struct.get('structs')
    if not isinstance(items, list) or not items:
        problems.append(f'{name}.structs must be a list with one struct or more.')
        return

    for index, item in enumerate(items):
        location = f'{name}.structs[{index}]'
        _check_struct(location, item, problems, allow_repeat=False)
        if isinstance(item, dict) and item.get('size') == REST_SIZE:
            problems.append(f'{location}.size `{REST_SIZE}` can not be inside a'
                            f' `{REPEAT_TYPE}` struct.')


def _check_rest_struct(name: str, struct: dict, problems: list[str],
                       variable_length: bool, is_last: bool) -> None:
    """
    Check a struct with `size: rest`, which takes the bytes left in the body.

    :type name: str
    :param name: The location of the struct, for the messages.

    :type struct: dict
    :param struct: The properties of the struct.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :type variable_length: bool
    :param variable_length: Is the action a variable length packet?

    :type is_last: bool
    :param is_last: Is it the last struct of the action?

    :rtype: None
    :return: Nothing.
    """
    struct_type = struct.get('type')
    if not isinstance(struct_type, str) or struct_type.lower() not in ('chars', REPEAT_TYPE):
        problems.append(f'{name}.size `{REST_SIZE}` needs the type `chars` or `{REPEAT_TYPE}`.')
    if not variable_length:
        problems.append(f'{name}.size `{REST_SIZE}` needs `variable_length: Yes` in the action.')
    if not is_last:
        problems.append(f'{name}.size `{REST_SIZE}` must be the last struct of the action.')


def _check_struct(name: str, struct: Any, problems: list[str], allow_repeat: bool) -> None:
    """
    Check one struct of an action.

    :type name: str
    :param name: The location of the struct, for the messages.

    :type struct: Any
    :param struct: The properties of the struct.

    :type problems: list[str]
    :param problems: The list where the problems are added.

    :type allow_repeat: bool
    :param allow_repeat: Can the struct have the type `repeat`?

    :rtype: None
    :return: Nothing.
    """
    if not isinstance(struct, dict):
        problems.append(f'{name} must be a mapping.')
        return

    struct_type = struct.get('type')
    known_type = isinstance(struct_type, str) and (
        struct_type.lower() in STRUCT_TYPES
        or (allow_repeat and struct_type.lower() == REPEAT_TYPE))
    if not known_type:
        problems.append(f'{name}.type `{struct_type}` is not a known struct type.')

    size = struct.get('size')
    if size is not None and size != REST_SIZE and not _is_count(size):
        problems.append(f'{name}.size `{size}` must be a number of 0 or more.')

    output = struct.get('output')
    if output is not None and not isinstance(output, dict):
        problems.append(f'{name}.output must be a mapping.')
    elif output:
        for key in OUTPUT_SIZES:
            value = output.get(key)
            if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
                problems.append(f'{name}.output.{key} `{value}` must be a number.')

    reference = struct.get('reference')
    if reference is not None and not isinstance(reference, dict):
        problems.append(f'{name}.reference must be a mapping.')


def _is_count(value: Any) -> bool:
    """
    Check that a value is a whole number of 0 or more, as a number or as text.

    :type value: Any
    :param value: The value to check.

    :rtype: bool
    :return: True when the value is a valid count.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return value.strip().isdigit()

    return isinstance(value, int) and value >= 0
