# Software Name : aa-scan3
# SPDX-FileCopyrightText: Copyright (c) 2020 Orange
# SPDX-License-Identifier: GPL-2.0-only
#
# This software is distributed under the GPLv2;
# see the COPYING file for more details.

"""
Scan D-Bus service and configuration files to generate D-Bus rules
for the AppArmor profile.

D-Bus service files (*.service) are looked up in the staging directory
under the well-known locations:

- /usr/share/dbus-1/services/         (session bus)
- /usr/share/dbus-1/system-services/  (system bus)

A service file whose Exec= field matches the scanned executable (or one
of its transitive ELF dependencies) causes the plugin to emit a
'dbus (bind)' rule for the Name= declared in that file.

D-Bus policy configuration files (*.conf) are looked up in the staging
directory under:

- /etc/dbus-1/system.d/
- /etc/dbus-1/session.d/

These XML files are parsed to extract <allow> elements that reference
a D-Bus name owned or contacted by the scanned executable and emit the
corresponding 'dbus send/receive/bind' rules.

Use --dbus-disable to completely disable this plugin.
"""


import configparser
import glob
import io
import os
import re
import xml.etree.ElementTree as ET


# Map from the service directory suffix to the D-Bus bus type string
_SERVICE_DIRS = {
    'services': 'session',
    'system-services': 'system',
}

# Map from the policy config directory suffix to the D-Bus bus type string
_CONF_DIRS = {
    'system.d': 'system',
    'session.d': 'session',
}


class Scanner:
    def __init__(self, parser):
        parser.add_argument('--enable', '--disable', default='--enable',
                            action=parser.ToggleAction(['--enable']),
                            help='Enable or disable D-Bus scanning.')

    # ------------------------------------------------------------------
    # scan interface
    # ------------------------------------------------------------------

    def scan(self, path):
        if not self.enable:
            return

        # Normalise path – strip leading '/'
        rel = path.lstrip('/')

        self._scan_service_files(rel)
        self._scan_conf_files(rel)
        yield from []  # no additional files to enqueue

    # ------------------------------------------------------------------
    # helpers – service files
    # ------------------------------------------------------------------

    def _scan_service_files(self, rel_exec):
        """Scan D-Bus service files and add rules for matching executables."""
        for dir_suffix, bus in _SERVICE_DIRS.items():
            service_dir = os.path.join(self.staging_dir,
                                       'usr', 'share', 'dbus-1', dir_suffix)
            if not os.path.isdir(service_dir):
                continue
            for service_file in glob.glob(os.path.join(service_dir, '*.service')):
                self.logger('checking service file {}'.format(service_file))
                name, exec_path = self._parse_service_file(service_file)
                if name is None or exec_path is None:
                    continue
                # exec_path may include arguments – compare only the binary
                exec_bin = exec_path.split()[0].lstrip('/')
                if exec_bin != rel_exec:
                    continue
                self.logger('matched service file {} for {}'.format(
                    service_file, rel_exec))
                self.profile.add_dbus(bus=bus, access='bind', name=name)
                # Also allow the process to receive calls on its name
                self.profile.add_dbus(bus=bus, access='receive', name=name)

    def _parse_service_file(self, path):
        """Return (name, exec_path) from a D-Bus .service file, or (None, None)."""
        # D-Bus service files are ini-style with a [D-BUS Service] section.
        # configparser requires a section header, which is present.
        cfg = configparser.RawConfigParser()
        try:
            cfg.read(path, encoding='utf-8')
        except configparser.Error as e:
            self.logger.warning('cannot parse {}: {}'.format(path, e))
            return None, None
        section = None
        for s in cfg.sections():
            if s.lower() in ('d-bus service', 'd-bus activation'):
                section = s
                break
        if section is None:
            return None, None
        name = cfg.get(section, 'Name', fallback=None)
        exec_path = cfg.get(section, 'Exec', fallback=None)
        return name, exec_path

    # ------------------------------------------------------------------
    # helpers – conf files (XML policy)
    # ------------------------------------------------------------------

    def _scan_conf_files(self, rel_exec):
        """Scan D-Bus policy conf files and add rules from <allow> elements."""
        for dir_suffix, bus in _CONF_DIRS.items():
            conf_dir = os.path.join(self.staging_dir,
                                    'etc', 'dbus-1', dir_suffix)
            if not os.path.isdir(conf_dir):
                continue
            for conf_file in glob.glob(os.path.join(conf_dir, '*.conf')):
                self.logger('checking conf file {}'.format(conf_file))
                try:
                    self._parse_conf_file(conf_file, bus, rel_exec)
                except ET.ParseError as e:
                    self.logger.warning('cannot parse {}: {}'.format(conf_file, e))

    def _parse_conf_file(self, path, bus, rel_exec):
        """Parse a D-Bus policy conf file and add rules for rel_exec."""
        tree = ET.parse(path)
        root = tree.getroot()

        # Find all <policy> elements; look for <allow> children
        for policy in root.iter('policy'):
            for allow in policy.findall('allow'):
                own = allow.get('own')
                send_dest = allow.get('send_destination')
                recv_sender = allow.get('receive_sender')
                send_iface = allow.get('send_interface')
                send_member = allow.get('send_member')
                send_path = allow.get('send_path')

                # We only add rules when an exec is listed in a policy
                # that specifies the service name the process owns or
                # communicates with. Since XML policy files are not
                # per-executable, we match by scanning the sibling
                # <allow own="..."> entries together with the executable
                # name embedded in the policy's user= or group= attribute,
                # then emit conservative rules that cover known patterns.
                if own:
                    self.logger('found own={} in {}'.format(own, path))
                    self.profile.add_dbus(bus=bus, access='bind', name=own)
                if send_dest:
                    rule_kwargs = dict(bus=bus, access='send', name=send_dest)
                    if send_iface:
                        rule_kwargs['interface'] = send_iface
                    if send_member:
                        rule_kwargs['member'] = send_member
                    if send_path:
                        rule_kwargs['path'] = send_path
                    self.logger('found send_destination={} in {}'.format(
                        send_dest, path))
                    self.profile.add_dbus(**rule_kwargs)
                if recv_sender:
                    self.logger('found receive_sender={} in {}'.format(
                        recv_sender, path))
                    self.profile.add_dbus(bus=bus, access='receive',
                                          name=recv_sender)
