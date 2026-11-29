#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
"""
Command line of SniParInject: sniff the packets described by a settings file.
"""
import argparse
import sys
from importlib.metadata import PackageNotFoundError, version

import yaml

from .core.errors import GameError
from .core.settings import Settings
from .network_sniffer import NetworkSniffer
from .proxy import GameProxy


def package_version() -> str:
    """
    Get the installed version of the package.

    :rtype: str
    :return: The version, or `unknown` when the package metadata is missing.
    """
    try:
        return version('sniparinject')
    except PackageNotFoundError:
        return 'unknown'


def build_parser() -> argparse.ArgumentParser:
    """
    Build the parser of the command line arguments.

    :rtype: argparse.ArgumentParser
    :return: The parser.
    """
    parser = argparse.ArgumentParser(
        prog='sniparinject',
        description='Sniff the network packets of a game and print them as '
                    'the settings file describes. Sniffing a network '
                    'interface needs root permissions; reading a capture '
                    'file (Network.offline) does not. With a Proxy section '
                    'the game connects through SniParInject instead.',
        epilog='The settings keys are described in sniparinject-settings(5).',
    )
    parser.add_argument('settings', help='the YAML settings file')
    parser.add_argument('--version', action='version',
                        version=f'%(prog)s {package_version()}')
    return parser


def create_runner(settings_path: str) -> NetworkSniffer | GameProxy:
    """
    Choose how the packets are read: through the proxy when the settings
    have a `Proxy` section, otherwise with the sniffer.

    :type settings_path: str
    :param settings_path: The path of the YAML file with settings.

    :rtype: NetworkSniffer | GameProxy
    :return: The sniffer or the proxy, ready to start.
    """
    settings = Settings(settings_path).get_dictionary()
    if isinstance(settings, dict) and 'Proxy' in settings:
        return GameProxy(settings_path)
    return NetworkSniffer(settings_path)


def main(argv: list[str] | None = None) -> int:
    """
    Run the sniffer, or the proxy, with the settings file given in the arguments.

    :type argv: list[str] | None
    :param argv: The arguments, without the program name. None reads sys.argv.

    :rtype: int
    :return: The exit status: 0 on success, 1 on an error, 130 on Ctrl+C.
    """
    arguments = build_parser().parse_args(argv)
    try:
        create_runner(arguments.settings).start()
    except KeyboardInterrupt:
        return 130
    except (GameError, OSError, ValueError, yaml.YAMLError) as error:
        print(f'sniparinject: {error}', file=sys.stderr)
        return 1
    return 0
