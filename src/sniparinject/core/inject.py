#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Build the packets of the `Inject` settings: the bytes that a key combination
sends to the client or to the server.
"""
from dataclasses import dataclass
from struct import error as StructError
from struct import pack
from typing import Any

# pylint: disable=import-error
from .structs import STRUCT_TYPES

SIDES = ('node', 'host')
TEXT_SYMBOLS = ('c', 's')


@dataclass(frozen=True)
class Injection:
    """
    One key combination of the `Inject` settings.

    :ivar keys: The key combination as written in the settings.
    :ivar side: `node` sends the packet to the server as if the client sent
                it, `host` sends it to the client as if the server sent it.
    :ivar data: The bytes of the packet.
    """
    keys: str
    side: str
    data: bytes

    def __str__(self) -> str:
        """
        Show the injection as its keys, its side and its bytes.

        :rtype: str
        :return: For example `rightctrl+1 -> node 7d 00`.
        """
        data = self.data.hex(' ')
        return f'{self.keys} -> {self.side} {data}'


def build_injections(settings: dict) -> list[Injection]:
    """
    Build the packets of every key combination of the `Inject` settings.

    :type settings: dict
    :param settings: All the settings.

    :rtype: list[Injection]
    :return: One injection for each key combination, empty without `Inject`.

    :raises ValueError: With every problem found, one per line.
    """
    inject = settings.get('Inject')
    if inject is None:
        return []
    if not isinstance(inject, dict):
        raise ValueError('Inject must be a mapping.')

    problems: list[str] = []
    device = inject.get('device')
    if device is not None and not isinstance(device, str):
        problems.append(f'Inject.device `{device}` must be a path, for example /dev/input/event3.')

    keys = inject.get('keys')
    if not isinstance(keys, dict) or not keys:
        problems.append('Inject.keys must be a mapping of key combinations.')
        keys = {}

    injections = []
    for combination, packet in keys.items():
        try:
            injections.append(_build_injection(settings, combination, packet))
        except ValueError as error:
            problems.append(str(error))

    if problems:
        raise ValueError('\n'.join(problems))

    return injections


def parse_keys(combination: Any) -> list[str]:
    """
    Split a key combination into its key names.

    :type combination: Any
    :param combination: Key names joined with `+`, for example `rightctrl+1`.

    :rtype: list[str]
    :return: The key names in lower case; the last one is the key that sends
             the packet, the others are held down.

    :raises ValueError: When the combination is not text or has an empty name.
    """
    names = str(combination).lower().split('+') if isinstance(combination, (str, int)) else []
    names = [name.strip() for name in names]
    if isinstance(combination, bool) or not names or not all(names):
        raise ValueError(f'Inject.keys `{combination}` must be key names joined with `+`,'
                         ' for example rightctrl+1.')

    return names


def _build_injection(settings: dict, combination: Any, packet: Any) -> Injection:
    """
    Build the packet of one key combination.

    :type settings: dict
    :param settings: All the settings.

    :type combination: Any
    :param combination: The key combination.

    :type packet: Any
    :param packet: The properties of the packet: `side` and `raw`, or `side`,
                   `packet` and `values`.

    :rtype: Injection
    :return: The injection.

    :raises ValueError: When the packet can not be built.
    """
    parse_keys(combination)
    name = f'Inject.keys.{combination}'
    if not isinstance(packet, dict):
        raise ValueError(f'{name} must be a mapping.')

    side = packet.get('side')
    if side not in SIDES:
        raise ValueError(f'{name}.side `{side}` must be node or host.')

    has_raw, has_packet = 'raw' in packet, 'packet' in packet
    if has_raw == has_packet:
        raise ValueError(f'{name} needs `raw` or `packet`, not both.')

    if has_raw:
        data = _parse_raw(name, packet['raw'])
    else:
        data = _pack(settings, name, side, packet['packet'], packet.get('values'))

    return Injection(str(combination), side, data)


def _parse_raw(name: str, raw: Any) -> bytes:
    """
    Read the bytes of a `raw` packet.

    :type name: str
    :param name: The location of the packet, for the messages.

    :type raw: Any
    :param raw: Hexadecimal text, spaces are allowed, for example `7e 00`.

    :rtype: bytes
    :return: The bytes.

    :raises ValueError: When the text is not hexadecimal or is empty.
    """
    try:
        data = bytes.fromhex(raw) if isinstance(raw, str) else b''
    except ValueError:
        data = b''
    if not data:
        raise ValueError(f'{name}.raw `{raw}` must be hexadecimal bytes, for example 7e 00.')

    return data


def _pack(settings: dict, name: str, side: str, packet_id: Any, values: Any) -> bytes:
    """
    Pack the id and the values of a packet with the structs of its action.

    The id is two bytes in little-endian. A variable length action gets the
    total length of the packet after the id.

    :type settings: dict
    :param settings: All the settings.

    :type name: str
    :param name: The location of the packet, for the messages.

    :type side: str
    :param side: `node` or `host`, the side of the action.

    :type packet_id: Any
    :param packet_id: The id of the packet, for example 0x89.

    :type values: Any
    :param values: One value for each struct of the action.

    :rtype: bytes
    :return: The bytes of the packet.

    :raises ValueError: When the action is missing or the values do not fit.
    """
    game = settings.get('Game')
    side_settings = game.get(side) if isinstance(game, dict) else None
    actions = side_settings.get('actions') if isinstance(side_settings, dict) else None
    actions = actions if isinstance(actions, dict) else {}
    if isinstance(packet_id, bool) or not isinstance(packet_id, int) or packet_id not in actions:
        raise ValueError(f'{name}.packet `{packet_id}` is not an action of Game.{side}.actions.')

    action = actions[packet_id] if isinstance(actions[packet_id], dict) else {}
    structs: list[Any] = action.get('structs') or []
    structs = structs if isinstance(structs, list) else []
    values = [] if values is None else values
    if not isinstance(values, list) or len(values) != len(structs):
        raise ValueError(f'{name}.values must be a list with {len(structs)} values,'
                         f' one for each struct of the action 0x{packet_id:x}.')

    try:
        body = _pack_values(structs, values)
    except StructError as error:
        raise ValueError(f'{name}.values {values} do not fit the structs of the action'
                         f' 0x{packet_id:x}: {error}.') from error

    if action.get('variable_length'):
        return pack('<HH', packet_id, 4 + len(body)) + body

    return pack('<H', packet_id) + body


def _pack_values(structs: list[Any], values: list[Any]) -> bytes:
    """
    Pack one value for each struct, in little-endian. Text is encoded in
    UTF-8, and a number struct with a size takes a list of that many numbers.

    :type structs: list[Any]
    :param structs: The structs of the action.

    :type values: list[Any]
    :param values: The values, as many as the structs.

    :rtype: bytes
    :return: The packed values.

    :raises StructError: When a value does not fit its struct.
    """
    symbols = ''
    arguments: list[Any] = []
    for struct, value in zip(structs, values, strict=True):
        symbol, count = _struct_symbol(struct)
        symbols += f'{count}{symbol}' if count > 1 else symbol
        if symbol in TEXT_SYMBOLS:
            arguments.append(value.encode('utf-8') if isinstance(value, str) else value)
        elif count > 1:
            arguments.extend(value if isinstance(value, list) else [value])
        else:
            arguments.append(value)

    return pack(f'<{symbols}', *arguments)


def _struct_symbol(struct: Any) -> tuple[str, int]:
    """
    Get the symbol of the `struct` module and the repeat count of a struct.

    :type struct: Any
    :param struct: The properties of the struct.

    :rtype: tuple[str, int]
    :return: The symbol and how many times it repeats.

    :raises ValueError: When the struct type is not known.
    """
    struct = struct if isinstance(struct, dict) else {}
    struct_type = struct.get('type')
    known = STRUCT_TYPES.get(struct_type.lower()) if isinstance(struct_type, str) else None
    if known is None:
        raise ValueError(f'The struct type `{struct_type}` is not known.')

    size = struct.get('size') or 1
    return known[0], max(int(size), 1)
