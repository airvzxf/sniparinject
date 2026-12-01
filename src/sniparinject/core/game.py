#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Parse the game data.
"""
from logging import getLogger
from struct import unpack, unpack_from
from typing import Any, cast

from scapy.compat import raw
from scapy.layers.l2 import Ether
from scapy.packet import Raw

# pylint: disable=import-error
from .display import show
from .errors import PARSE_ERRORS, GameError, SettingsError
from .settings import Settings
from .structs import REPEAT_TYPE, REST_SIZE, STRUCT_TYPES
from .text_style import TextStyle
from .utility import Utility

logger = getLogger(__name__)


class Game:
    """
    Parse the game data.
    """

    def __init__(self, settings_path: str, is_host: bool, packet: Ether | bytes):
        """
        Parse the game data.

        :type settings_path: str
        :param settings_path: The file path with all the settings.

        :type is_host: bool
        :param is_host: Is this response by the host?

        :type packet: Ether | bytes
        :param packet: Ethernet packet, or the game data already taken from it.

        :rtype: None
        :return: Nothing.
        """
        data = packet if isinstance(packet, bytes) else raw(cast(Raw, packet.getlayer(Raw)))
        self.raw_data = data
        self.raw_data_copy = data
        self.settings_path = settings_path
        self.request = 'host' if is_host else 'node'
        self.display_message = True

    def start(self) -> None:
        """
        Start to process the network packets sniffer and parse.

        :rtype: None
        :return: Nothing.
        """
        try:
            self._parse_packets()
        except PARSE_ERRORS as error:
            self._print_error(str(error))

    @classmethod
    def complete_length(cls, settings_path: str, is_host: bool, data: bytes) -> int:
        """
        Measure how many bytes at the start of the data are complete packets.

        The size of each packet comes from its action: the id plus its structs,
        or the length after the id when it is a variable length packet. The
        bytes after the last complete packet wait for the next TCP segment.
        An unknown id, or settings that can not give a size, take all the
        data, so the parser shows it as before.

        :type settings_path: str
        :param settings_path: The file path with all the settings.

        :type is_host: bool
        :param is_host: Is this data sent by the host?

        :type data: bytes
        :param data: The game data, which can end with an incomplete packet.

        :rtype: int
        :return: The number of bytes of the complete packets.
        """
        game = cls(settings_path, is_host, data)
        try:
            actions = game._get_settings().get('actions') or {}
        except PARSE_ERRORS:
            return len(data)

        offset = 0
        while len(data) - offset >= 2:
            packet_id, = unpack_from('<H', data, offset)
            if packet_id not in actions:
                return len(data)

            size = game._packet_size(actions.get(packet_id) or {}, data, offset)
            if size is None:
                return len(data)
            if offset + size > len(data):
                break
            offset += size

        return offset

    def _packet_size(self, action: dict, data: bytes, offset: int) -> int | None:
        """
        Get the size of the packet that starts at the offset.

        A variable length packet without its whole header returns the header
        size, so the caller waits for more data.

        :type action: dict
        :param action: Properties of the action of the packet.

        :type data: bytes
        :param data: The game data.

        :type offset: int
        :param offset: The position of the packet id in the data.

        :rtype: int | None
        :return: The size of the packet, or None when it can not be known.
        """
        header_size = 4
        if action.get('variable_length'):
            if len(data) - offset < header_size:
                return header_size
            size, = unpack_from('<H', data, offset + 2)
            return size if size >= header_size else None

        try:
            _, structs_size = self._join_structs(self._validate_structs(action))
        except PARSE_ERRORS:
            return None

        return 2 + structs_size

    def _print_error(self, error: str) -> None:
        """
        Print the error.

        :type error: str
        :param error: Error message.

        :rtype: None
        :return: Nothing.
        """
        message = Utility.text_error_format(f'Error {self.request.upper()}: {error}')
        data = Utility.text_error_format(f'Data: {self.raw_data.hex()}')
        data_copy = Utility.text_error_format(f'Data Error: {self.raw_data_copy.hex()}')
        logger.error('%s\n%s\n%s\n', message, data, data_copy)

    @staticmethod
    def _bytes_text(size: int) -> str:
        """
        Write a number of bytes, for example `1 byte` or `4 bytes`.

        :type size: int
        :param size: The number of bytes.

        :rtype: str
        :return: The number with its unit.
        """
        return f'{size} byte' if size == 1 else f'{size} bytes'

    def _need_data(self, what: str, size: int) -> None:
        """
        Check that the data left has at least the given size.

        :type what: str
        :param what: What needs the bytes, with the verb, for example `The packet id needs`.

        :type size: int
        :param size: The number of bytes it needs.

        :rtype: None
        :return: Nothing.

        :raises GameError: When the data left is shorter.
        """
        if len(self.raw_data_copy) < size:
            raise GameError(f'{what} {self._bytes_text(size)},'
                            f' but the data has {self._bytes_text(len(self.raw_data_copy))}.')

    def _parse_packets(self) -> None:
        """
        Start the parse of the packets.

        :rtype: None
        :return: Nothing.
        """
        while True:
            settings = self._get_settings()

            self._need_data('The packet id needs', 2)
            packet_id, = unpack('<H', self._get_data(2))
            actions = settings.get('actions') or {}
            if packet_id not in actions:
                if self.display_message:
                    show(self.settings_path,
                         f'{self.request.upper()}'
                         f' | ID {hex(packet_id)}'
                         f' | {self.raw_data_copy.hex()}\n'
                         f'     |-> {self.raw_data.hex()}')
                return

            action = actions.get(packet_id) or {}
            message = self._execute_action(action)
            self._display_message(action, message)

            if len(self.raw_data_copy) < 1:
                return

    def _get_settings(self) -> dict:
        """
        Validate and return the settings dictionary.

        :rtype: dict
        :return: The actions with the settings.

        :raises SettingsError: When the settings have no `Game` section.
        """
        general_settings: dict = {}
        try:
            general_settings = Settings(self.settings_path).get_dictionary().get('Game') or {}
        except PARSE_ERRORS as error:
            raise SettingsError('The Game settings are missing.') from error

        if len(general_settings) < 1:
            raise SettingsError('The Game settings are missing.')

        if self.request == 'host':
            settings = general_settings.get('host') or {}
        else:
            settings = general_settings.get('node') or {}

        display_message = settings.get('display_message')
        self.display_message = True if display_message is None else bool(display_message)

        return settings

    def _execute_action(self, action: dict) -> str:
        """
        Create an output given the action settings.

        :type action: dict
        :param action: Properties of the actions.

        :rtype: str
        :return: Message of this action.
        """
        self._validate_action(action)
        message = self._generate_title_action(action)

        next_packets = None
        if action.get('variable_length'):
            message_length, next_packets = self._split_variable_length()
            message += message_length

        structs = self._validate_structs(action)
        if structs:
            message += self._convert_structs_to_format(structs)

        if next_packets is not None:
            if len(self.raw_data_copy) > 0:
                message += self.text_format(' Data', TextStyle.BOLD)
                message += self.text_format(f' {self.raw_data_copy.hex()}', TextStyle.LIGHT)
                message += self.text_format(' |')
            self.raw_data_copy = next_packets

        return message

    def _split_variable_length(self) -> tuple[str, bytes]:
        """
        Read the length of a variable length packet and keep only its body.

        The two bytes after the packet id are the total length of the packet,
        including the id and the length itself. After this call the data to
        parse is the body of the packet, and the returned bytes are the next
        packets.

        :rtype: tuple[str, bytes]
        :return: The message with the length and the data of the next packets.
        """
        header_size = 4
        if len(self.raw_data_copy) < 2:
            raise GameError('The variable length packet has no length.')

        length, = unpack('<H', self._get_data(2))
        body_size = length - header_size
        if body_size < 0 or body_size > len(self.raw_data_copy):
            raise GameError(f'The packet length ({length}) does not match the data'
                            f' ({len(self.raw_data_copy) + header_size} bytes).')

        next_packets = self.raw_data_copy[body_size:]
        self.raw_data_copy = self.raw_data_copy[:body_size]

        message = self.text_format(' Length', TextStyle.BOLD)
        message += self.text_format(f' {length}', TextStyle.LIGHT)
        message += self.text_format(' |')

        return message, next_packets

    @staticmethod
    def _validate_action(action: dict) -> None:
        """
        Validate the action.

        :type action: dict
        :param action: Properties of the actions.

        :rtype: None
        :return: Nothing

        :raises GameError: When the action is empty.
        """
        if len(action.keys()) == 0:
            raise GameError('The action is empty.')

    @staticmethod
    def _validate_structs(action: dict) -> list:
        """
        Validate the structs.

        :type action: dict
        :param action: Properties of the actions.

        :rtype: list
        :return: The list of the structs.
        """
        return action.get('structs') or []

    def _generate_title_action(self, action: dict) -> str:
        """
        Generate the title of the action.

        :type action: dict
        :param action: Properties of the actions.

        :rtype: str
        :return: Message of this action.
        """
        title = action.get('title') or ''
        direction = '<--' if self.request == 'host' else '-->'
        message = self.text_format(f'{direction} {title}', TextStyle.TITLE)
        message += self.text_format(' |')

        return message

    @staticmethod
    def _struct_label(struct: dict, number: int) -> str:
        """
        Name a struct in an error message: its name, or its number.

        :type struct: dict
        :param struct: The struct information.

        :type number: int
        :param number: The position of the struct in its list, from 1.

        :rtype: str
        :return: For example `` `Name` `` or `number 2`.
        """
        name = struct.get('name') or None
        return f'`{name}`' if name else f'number {number}'

    def _struct_formats(self, structs: list) -> list[tuple[str, int]]:
        """
        Get the format and the size of each struct.

        A struct with `size: rest` takes the bytes left after the structs before
        it, so it reads the end of the body of a variable length packet.

        :type structs: list
        :param structs: List with the structs information.

        :rtype: list[tuple[str, int]]
        :return: The format of the `struct` module and the size in bytes of each struct.

        :raises GameError: When a struct has no type.
        """
        formats = []
        size = 0
        for number, struct in enumerate(structs, 1):
            struct_type_setting = struct.get('type') or None
            if struct_type_setting is None:
                raise GameError(f'The struct {self._struct_label(struct, number)} has no type.')

            if struct.get('size') == REST_SIZE:
                rest_size = max(len(self.raw_data_copy) - size, 0)
                formats.append((f'{rest_size}s', rest_size))
                size += rest_size
                continue

            struct_repeat_count = int(struct.get('size') or 0)
            struct_format = self._get_struct(struct_type_setting, struct_repeat_count)
            formats.append(struct_format)
            size += struct_format[1]

        return formats

    def _join_structs(self, structs: list) -> tuple[str, int]:
        """
        Join all the structs and return useful information.

        :type structs: list
        :param structs: List with the structs information.

        :rtype: tuple[str, int]
        :return: Return the format of the `struct` module and the size in bytes.
        """
        formats = self._struct_formats(structs)
        return ''.join(symbol for symbol, _ in formats), sum(size for _, size in formats)

    def _convert_structs_to_format(self, structs: list) -> str:
        """
        Convert the structs into message format.

        A struct with a `size` that is not a `chars` struct has that number of
        values, and they are shown separated by commas.

        :type structs: list
        :param structs: The list with the structs.

        :rtype: str
        :return: Message of this action.

        :raises GameError: When the data is shorter than the structs.
        """
        repeat = None
        if structs and self._is_repeat(structs[-1]):
            repeat = structs[-1]
            structs = structs[:-1]

        message = ''
        formats = self._struct_formats(structs)
        structs_size = sum(size for _, size in formats)
        self._need_data('The structs need', structs_size)
        data = self._get_data(structs_size)

        offset = 0
        for struct, (struct_format, struct_size) in zip(structs, formats, strict=True):
            values = unpack_from(f'<{struct_format}', data, offset)
            offset += struct_size
            message += self._get_struct_name_format(struct)
            text = ', '.join(str(self._format_value(struct, value)) for value in values)
            message += self.text_format(f' {text}', TextStyle.LIGHT)
            message += self.text_format(' |')

        if repeat is not None:
            message += self._convert_repeat_to_format(repeat, len(structs) + 1)

        return message

    def _format_value(self, struct: dict, variable: Any) -> Any:
        """
        Apply the `reference` and the `output` options of the struct to a value.

        :type struct: dict
        :param struct: The struct information.

        :type variable: Any
        :param variable: A value read from the data.

        :rtype: Any
        :return: The value to show.
        """
        struct_output: dict | None = struct.get('output') or None
        struct_reference: dict | None = struct.get('reference') or None
        if struct_reference and variable in struct_reference:
            variable = struct_reference[variable]
            struct_output = {}

        if struct_output:
            variable = self._get_struct_output_type(struct_output, variable)
            variable = self._get_struct_output_zero_fill(struct_output, variable)
            variable = self._get_struct_output_auto_zero_fill(
                struct_output, variable, struct.get('type') or '')
            variable = self._get_struct_output_fill(struct_output, variable)
            variable = self._get_struct_output_fill_left(struct_output, variable)

        return variable

    @staticmethod
    def _is_repeat(struct: dict) -> bool:
        """
        Check if the struct repeats its own structs until the end of the body.

        :type struct: dict
        :param struct: The struct information.

        :rtype: bool
        :return: True when the struct type is `repeat`.
        """
        struct_type = struct.get('type')
        return isinstance(struct_type, str) and struct_type.lower() == REPEAT_TYPE

    def _convert_repeat_to_format(self, repeat: dict, number: int) -> str:
        """
        Convert a `repeat` struct into message format.

        The structs of the `repeat` struct are one item. The items are read
        until the body has less bytes than one item, and those bytes stay in
        the data, so the action shows them after the items.

        :type repeat: dict
        :param repeat: The struct with the type `repeat` and its own structs.

        :type number: int
        :param number: The position of the `repeat` struct in its list, from 1.

        :rtype: str
        :return: Message with the number of items and each item.

        :raises GameError: When the `repeat` struct has no structs, or they have no size.
        """
        label = self._struct_label(repeat, number)
        items = repeat.get('structs') or []
        if not items:
            raise GameError(f'The repeat struct {label} has no structs.')

        _, item_size = self._join_structs(items)
        if item_size < 1:
            raise GameError(f'The structs of the repeat struct {label} have no size.')
        count = len(self.raw_data_copy) // item_size

        message = self._get_struct_name_format(repeat)
        message += self.text_format(f' {count}', TextStyle.LIGHT)
        message += self.text_format(' |')
        for item in range(1, count + 1):
            message += self.text_format(f' #{item}', TextStyle.BOLD)
            message += self._convert_structs_to_format(items)

        return message

    def _get_struct_name_format(self, struct: dict) -> str:
        """
        Get the struct name with format.

        :type struct: dict
        :param struct: The struct information of the output.

        :rtype: str
        :return: Message with format.
        """
        struct_name: str | None = struct.get('name') or None
        if struct_name:
            return self.text_format(f' {struct_name}', TextStyle.BOLD)

        return ''

    @staticmethod
    def _get_struct_output_type(struct: dict, variable: Any) -> Any:
        """
        Get the struct output type with format.

        :type struct: dict
        :param struct: The struct information of the output.

        :type struct: Any
        :param struct: The variable which will be replaced.

        :rtype: Any
        :return: Variable with the format.
        """
        struct_output_type: str | None = struct.get('type') or None
        if struct_output_type and struct_output_type.lower() == 'hex':
            return variable.hex() if isinstance(variable, bytes) else hex(variable)

        is_text = struct_output_type and struct_output_type.lower() == 'text'
        if is_text and isinstance(variable, bytes):
            return variable.split(b'\x00', 1)[0].decode('utf-8', errors='replace')

        return variable

    @staticmethod
    def _get_struct_output_zero_fill(struct: dict, variable: Any) -> Any:
        """
        Get the struct output of zero fill with format.

        :type struct: dict
        :param struct: The struct information of the output.

        :type struct: Any
        :param struct: The variable which will be replaced.

        :rtype: Any
        :return: Variable with the format.
        """
        output_zero_fill: int = struct.get('zero_fill') or 0
        if output_zero_fill > 0:
            return Game._zero_fill(variable, output_zero_fill)

        return variable

    @staticmethod
    def _zero_fill(variable: Any, width: int) -> str:
        """
        Add zeros to the left until the text has the given width.
        For a hexadecimal value the zeros go after the `0x` prefix.

        :type variable: Any
        :param variable: The variable which will be filled.

        :type width: int
        :param width: The width of the text with the zeros.

        :rtype: str
        :return: The text with the zeros, for example `0x0012`.
        """
        text = str(variable)
        sign = '-' if text.startswith('-') else ''
        digits = text[len(sign):]
        if digits.startswith('0x'):
            return f'{sign}0x{digits[2:].zfill(width - len(sign) - 2)}'

        return text.zfill(width)

    def _get_struct_output_auto_zero_fill(self, struct: dict,
                                          variable: Any, struct_type: str) -> Any:
        """
        Get the struct output of auto zero fill with format.

        :type struct: dict
        :param struct: The struct information of the output.

        :type struct: Any
        :param struct: The variable which will be replaced.

        :type struct_type: str
        :param struct_type: The type of the struct.

        :rtype: Any
        :return: Variable with the format.
        """
        output_auto_zero_fill: bool = struct.get('auto_zero_fill') or False
        if output_auto_zero_fill:
            _, struct_size = self._get_struct(struct_type or '')
            struct_size *= 2
            struct_size += 2
            return self._zero_fill(variable, struct_size)

        return variable

    @staticmethod
    def _get_struct_output_fill(struct: dict, variable: Any) -> Any:
        """
        Get the struct output with fill left format.

        :type struct: dict
        :param struct: The struct information of the output.

        :type struct: Any
        :param struct: The variable which will be replaced.

        :rtype: Any
        :return: Variable with the format.
        """
        output_fill: int = struct.get('fill') or 0
        if output_fill > 0:
            return str(variable).ljust(output_fill)

        return variable

    @staticmethod
    def _get_struct_output_fill_left(struct: dict, variable: Any) -> Any:
        """
        Get the struct output with fill left format.

        :type struct: dict
        :param struct: The struct information of the output.

        :type struct: Any
        :param struct: The variable which will be replaced.

        :rtype: Any
        :return: Variable with the format.
        """
        output_fill_left: int = struct.get('fill_left') or 0
        if output_fill_left > 0:
            variable = str(variable).rjust(output_fill_left)

        return variable

    def _get_struct(self, struct_type: str, repeat_count: int = 1) -> tuple[str, int]:
        """
        Map of the structs with the correlated symbol.

        :type struct_type: str
        :param struct_type: Full name description.

        :type repeat_count: int
        :param repeat_count: Times that the symbol will repeat.

        :rtype: tuple[str, int]
        :return: The struct symbol and its size.
        """
        struct = STRUCT_TYPES.get(struct_type.lower()) if isinstance(struct_type, str) else None
        if struct is None:
            raise GameError(f'The struct type `{struct_type}` is not known.')

        symbol, size = struct
        if repeat_count > 1:
            size *= repeat_count
            symbol = f'{repeat_count}{symbol}'

        return symbol, size

    def _get_data(self, size: int) -> bytes:
        """
        Split the data in two parts.
        The first one is returned the second is updated in the referenced variable.

        :type size: int
        :param size: Size of data which will split.

        :rtype: bytes
        :return: The split data.
        """
        data = self.raw_data_copy[:size]
        self.raw_data_copy = self.raw_data_copy[size:]

        return data

    def _display_message(self, action: dict, message: str) -> None:
        """
        Print message in the console.

        :type message: str
        :param message: Size of data which will split.

        :rtype: None
        :return: Nothing.
        """
        action_display_info = action.get('display_message')

        if self.display_message and action_display_info is None:
            show(self.settings_path, message)
            return

        if action_display_info:
            show(self.settings_path, message)
            return

    def text_format(self, text: str, style: TextStyle = TextStyle.NORMAL) -> str:
        """
        Prints the text format for host output.

        Style:
        - NORMAL = '0'
        - BOLD = '1'
        - LIGHT = '2'
        - ITALIC = '3'
        - UNDERLINE = '4'
        - SELECTED = '7'
        - STRIKETHROUGH = '9'
        - DOUBLE_UNDERLINE = '21'

        :type text: str
        :param text: The text which will be format.

        :type style: TextStyle
        :param style: Set the style of the text.

        :rtype: str
        :return: The format code.
        """
        format_code = ''

        if style == TextStyle.TITLE:
            format_code += '00;93;'

        if style == TextStyle.NORMAL:
            format_code += '00;30;'

        if style == TextStyle.BOLD:
            format_code += '00;37;'

        if style == TextStyle.LIGHT:
            format_code += '00;96;'

        format_code += '44' if self.request == 'host' else '100'

        return f'\x1b[{format_code}m{text}\x1b[0m'
