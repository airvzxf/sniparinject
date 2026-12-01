#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Errors raised while the game data is parsed.
"""
from struct import error as StructError

from yaml import YAMLError


class GameError(RuntimeError):
    """
    The game data or its settings can not be parsed. The argument is the message.
    """


class SettingsError(GameError):
    """
    The settings file is missing, empty or not valid.
    """


# Errors that bad game data or a bad settings file can raise while parsing.
PARSE_ERRORS: tuple[type[Exception], ...] = (
    GameError,
    StructError,
    YAMLError,
    OSError,
    ValueError,
    TypeError,
    LookupError,
    ArithmeticError,
    AttributeError,
)
