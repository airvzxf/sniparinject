#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Read the keyboard in its own thread and call back when a key combination of
the `Inject` settings is pressed.

The keys are read from the input devices (/dev/input/event*), so they work
while the game window has the focus, and the game still gets them.
"""
import selectors
from collections.abc import Callable
from glob import glob
from logging import getLogger
from threading import Thread
from typing import Any

# pylint: disable=import-error
from .core.errors import SettingsError
from .core.inject import Injection, parse_keys

KEY_DOWN = 1
EV_KEY = 1
# A name that means the key on either side of the keyboard.
EITHER_SIDE = {
    'ctrl': ('KEY_LEFTCTRL', 'KEY_RIGHTCTRL'),
    'shift': ('KEY_LEFTSHIFT', 'KEY_RIGHTSHIFT'),
    'alt': ('KEY_LEFTALT', 'KEY_RIGHTALT'),
    'meta': ('KEY_LEFTMETA', 'KEY_RIGHTMETA'),
}
logger = getLogger(__name__)


def key_codes(name: str, codes: dict[str, Any]) -> frozenset[int]:
    """
    Get the codes of a key name.

    :type name: str
    :param name: The key name in lower case, for example `rightctrl` or `1`.

    :type codes: dict[str, Any]
    :param codes: The evdev names and codes (evdev.ecodes.ecodes).

    :rtype: frozenset[int]
    :return: The codes; `ctrl`, `shift`, `alt` and `meta` have two.

    :raises SettingsError: When the key name is not known.
    """
    names = EITHER_SIDE.get(name, (f'KEY_{name.upper()}',))
    found = frozenset(codes[key] for key in names if isinstance(codes.get(key), int))
    if not found:
        raise SettingsError(f'Inject.keys: the key `{name}` is not known. Use the names of'
                            ' the Linux input keys without KEY_, for example rightctrl, f5 or 1.')

    return found


class KeyboardListener:
    """
    Watch the keyboards and call back with the injection of each key
    combination that is pressed.
    """

    def __init__(self, injections: list[Injection], device: str | None,
                 on_inject: Callable[[Injection], None], codes: dict[str, Any]) -> None:
        """
        Resolve the key names of the injections.

        :type injections: list[Injection]
        :param injections: The key combinations and their packets.

        :type device: str | None
        :param device: The input device to read, or None to read every keyboard.

        :type on_inject: Callable[[Injection], None]
        :param on_inject: Called from the keyboard thread when a key combination
                          is pressed.

        :type codes: dict[str, Any]
        :param codes: The evdev names and codes (evdev.ecodes.ecodes).

        :rtype: None
        :return: Nothing.

        :raises SettingsError: When a key name is not known.
        """
        self.device = device
        self.on_inject = on_inject
        self.pressed: set[int] = set()
        self.combinations: list[tuple[list[frozenset[int]], frozenset[int], Injection]] = []
        for injection in injections:
            names = parse_keys(injection.keys)
            held = [key_codes(name, codes) for name in names[:-1]]
            self.combinations.append((held, key_codes(names[-1], codes), injection))

    def handle_event(self, event_type: int, code: int, value: int) -> None:
        """
        Track the keys that are held down and call back when a combination is
        complete. Only the press of its last key sends the packet, so holding
        it down does not repeat it.

        :type event_type: int
        :param event_type: The type of the input event.

        :type code: int
        :param code: The key code.

        :type value: int
        :param value: 1 when the key goes down, 0 when it goes up, 2 on repeat.

        :rtype: None
        :return: Nothing.
        """
        if event_type != EV_KEY:
            return
        if value != KEY_DOWN:
            if not value:
                self.pressed.discard(code)
            return

        self.pressed.add(code)
        for held, keys, injection in self.combinations:
            if code in keys and all(self.pressed & key for key in held):
                self.on_inject(injection)

    def start(self) -> None:
        """
        Read the keyboards in a daemon thread.

        :rtype: None
        :return: Nothing.
        """
        Thread(target=self.run, name='keyboard', daemon=True).start()

    def run(self) -> None:
        """
        Open the keyboards and read their events until they are gone. A
        problem is logged and ends only the keyboard, the proxy keeps running.

        :rtype: None
        :return: Nothing.
        """
        try:
            # pylint: disable=import-outside-toplevel
            import evdev
        except ImportError:
            logger.error('Inject: the keys can not be read, install the evdev package.')
            return

        devices = self._open_devices(evdev)
        if not devices:
            return

        with selectors.DefaultSelector() as selector:
            for device in devices:
                selector.register(device, selectors.EVENT_READ)
            paths = ', '.join(device.path for device in devices)
            print(f'Inject: reading the keys of {paths}')
            while selector.get_map():
                for key, _ in selector.select():
                    self._read(selector, key.fileobj)

    def _read(self, selector: selectors.BaseSelector, device: Any) -> None:
        """
        Handle the pending events of one device, and stop watching it when it
        is unplugged.

        :type selector: selectors.BaseSelector
        :param selector: The selector that watches the devices.

        :type device: Any
        :param device: The evdev input device.

        :rtype: None
        :return: Nothing.
        """
        try:
            for event in device.read():
                self.handle_event(event.type, event.code, event.value)
        except OSError:
            selector.unregister(device)
            logger.error('Inject: the device %s is gone.', device.path)

    def _open_devices(self, evdev: Any) -> list[Any]:
        """
        Open the device of the settings, or every device that is a keyboard.

        :type evdev: Any
        :param evdev: The evdev module.

        :rtype: list[Any]
        :return: The open devices, empty after logging the reason.
        """
        paths = [self.device] if self.device else sorted(glob('/dev/input/event*'))
        devices, denied = [], []
        for path in paths:
            try:
                device = evdev.InputDevice(path)
            except PermissionError:
                denied.append(path)
                continue
            except OSError as error:
                logger.error('Inject: can not open %s: %s', path, error)
                continue
            keys = device.capabilities().get(EV_KEY, [])
            if self.device or (evdev.ecodes.KEY_A in keys and evdev.ecodes.KEY_ENTER in keys):
                devices.append(device)
            else:
                device.close()

        if not devices:
            if denied:
                logger.error('Inject: no permission to read %s. Run sniparinject as root,'
                             ' or add the user to the `input` group.', ', '.join(denied))
            else:
                logger.error('Inject: no keyboard found in /dev/input.')

        return devices
