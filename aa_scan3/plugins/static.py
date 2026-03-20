# Software Name : aa-scan3
# SPDX-FileCopyrightText: Copyright (c) 2020 Orange
# SPDX-License-Identifier: GPL-2.0-only
#
# This software is distributed under the GPLv2;
# see the COPYING file for more details.
#
# Author: Yann E. MORIN <yann.morin@orange.com> et al.

"""
This plugins adds options to specify a list of rules and
capabilities from the command line.

The input file is not scanned by this plugin.
"""

import argparse


class Scanner:
    def __init__(self, parser):
        def check_path_rule(arg):
            if len(arg.split(':')) != 2:
                raise argparse.ArgumentTypeError('Malformed static path rule {!r}, expecting \'path:mode\''.format(arg))
            return arg

        def check_net_rule(arg):
            if len(arg.split(':')) != 2:
                raise argparse.ArgumentTypeError('Malformed static network rule {!r}, expecting \'domain:protocol\''.format(arg))
            return arg

        def check_dbus_rule(arg):
            # Expected format: bus:access:name  (name is optional)
            parts = arg.split(':', 2)
            if len(parts) < 2:
                raise argparse.ArgumentTypeError(
                    'Malformed static dbus rule {!r},'
                    " expecting 'bus:access' or 'bus:access:name'".format(arg))
            return arg

        parser.add_argument('--rule', metavar='PATH:MODE',
                            dest='rules', action='append', default=[], type=check_path_rule,
                            help='Accepts as argument path-based rule, where access MODE'
                            + ' is allowed on PATH.')
        parser.add_argument('--capability', metavar='CAPABILITY',
                            dest='capabilities', action='append', default=[],
                            help='Accepts as argument a capability, e.g.: dac_override.')
        parser.add_argument('--network', metavar='DOMAIN:PROTOCOL',
                            dest='networks', action='append', default=[], type=check_net_rule,
                            help='Accepts as argument a network rule, e.g.: inet6:stream.')
        parser.add_argument('--dbus', metavar='BUS:ACCESS[:NAME]',
                            dest='dbus', action='append', default=[], type=check_dbus_rule,
                            help='Accepts as argument a D-Bus rule in the form'
                            + ' BUS:ACCESS or BUS:ACCESS:NAME, e.g.:'
                            + ' system:bind:com.example.Foo.'
                            + ' BUS is "session" or "system"; ACCESS is one or more'
                            + ' of "send", "receive", "bind", "eavesdrop"'
                            + ' (comma-separated); NAME is an optional D-Bus'
                            + ' service name.')

    def once(self, _):
        new_files = []
        for rule in self.rules:
            path, mode = rule.split(':')
            self.profile.add_path(path, mode)
            if 'm' in mode:
                new_files.append(path)
        for capability in self.capabilities:
            self.profile.add_capability(capability)
        for network in self.networks:
            domain, protocol = network.split(':')
            self.profile.add_network(domain, protocol)
        for dbus_rule in self.dbus:
            parts = dbus_rule.split(':', 2)
            bus = parts[0]
            access = parts[1]
            name = parts[2] if len(parts) > 2 else None
            self.profile.add_dbus(bus=bus, access=access, name=name)
        return new_files
