#!/usr/bin/env python3
"""Configure TP-Link Easy Smart switches"""
import argparse
import getpass
import logging
import os
import re
import sys
from ipaddress import IPv4Address

import commands
import settings as st
from loglevel import loglevel
from network import ConnectionProblem, InterfaceProblem, Network
from switch import Switch, SwitchError, explain, parse_info

# ---- argument types ----


def port_list(text):
    """1,2,5-8"""
    ports = []
    for part in text.split(','):
        match = re.fullmatch(r'(\d+)(?:-(\d+))?', part, re.ASCII)
        if not match or int(match[2] or match[1]) < int(match[1]):
            raise argparse.ArgumentTypeError(f"invalid port list: {text!r}")
        ports += range(int(match[1]), int(match[2] or match[1]) + 1)
    return ports


def port_list_or_none(text):
    return [] if text == 'none' else port_list(text)


def on_off(text):
    if text not in ('on', 'off'):
        raise argparse.ArgumentTypeError("use on or off")
    return text == 'on'


def address(text):
    try:
        return str(IPv4Address(text))
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid address: {text}") from None


def mac_address(text):
    mac = text.lower().replace('-', ':')
    if not re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}', mac):
        raise argparse.ArgumentTypeError(f"invalid MAC address: {text}")
    return mac


def pattern(regex, hint):
    def check(text):
        if not re.fullmatch(regex, text):
            raise argparse.ArgumentTypeError(hint)
        return text
    return check


# ---- arguments ----

def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--switch-mac', '-s', type=mac_address, help="not needed if there is only one switch")
    parser.add_argument('--broadcast', '-b', action='store_true',
                        help="send requests (with the login) to the whole network, as earlier versions did")
    parser.add_argument('--interface', '-i', help="network interface, e.g. eth0 or en0")
    parser.add_argument('--username', '-u', default='admin')
    parser.add_argument('--password', '-p', help="better: environment variable SMRT_PASSWORD, or wait for the prompt")
    parser.add_argument('--loglevel', '-l', type=loglevel, default='INFO')
    parser.add_argument('--dry-run', '-n', action='store_true', help="show what would be sent, change nothing")
    parser.add_argument('--yes', '-y', action='store_true', help="do not ask before risky changes")
    parser.add_argument('--save', action='store_true', help="save the configuration after a change")
    add_commands(parser.add_subparsers(required=True, metavar='command'))
    return parser


SWITCH_STATE = {'type': on_off, 'metavar': 'on|off'}
PORT_LIST = {'type': port_list, 'metavar': 'PORTS', 'help': "e.g. 3 or 1,2,5-8"}
HUMAN = {'action': 'store_true', 'help': "readable text instead of raw values"}


def add_commands(subparsers):
    def add(name, function, description):
        """Returns the function that adds arguments to the new command"""
        command = subparsers.add_parser(name, help=description, description=description)
        command.set_defaults(function=function)
        return command.add_argument

    for group in (add_reading, add_ports, add_monitoring, add_vlan, add_qos, add_system):
        group(add)


def add_reading(add):
    add('info', commands.info, "name, address, firmware")
    add('check', commands.check, "read all settings and check that their format is known (changes nothing)")
    option = add('get', commands.get, "raw value of one setting, by name or number")
    option('setting')
    option('--human', '-H', **HUMAN)
    option = add('scan', commands.scan, "look for undocumented settings (reads only)")
    option('--human', '-H', **HUMAN)
    option('--all', action='store_true', help="also try numbers nobody has reported, takes minutes")


def add_ports(add):
    add('ports', commands.ports, "show ports")
    option = add('port', commands.port, "enable or disable ports, set speed and flow control")
    option('ports', **PORT_LIST)
    option('--state', **SWITCH_STATE)
    option('--speed', choices=st.SPEEDS)
    option('--flow', **SWITCH_STATE)
    option = add('lag', commands.lag, "show or set port trunks")
    option('group', type=int, nargs='?')
    option('--ports', **PORT_LIST)
    option('--delete', action='store_true')
    option = add('igmp', commands.igmp, "IGMP snooping")
    option('state', nargs='?', **SWITCH_STATE)
    option('--suppression', help="report message suppression", **SWITCH_STATE)


def add_monitoring(add):
    add('stats', commands.stats, "port statistics")
    option = add('mirror', commands.mirror, "port mirroring")
    option('--to', type=int, metavar='PORT', help="port that gets the copy")
    option('--ingress', type=port_list, default=[], metavar='PORTS')
    option('--egress', type=port_list, default=[], metavar='PORTS')
    option('--off', action='store_true')
    option = add('cable', commands.cable, "cable test")
    option('ports', **PORT_LIST)
    option = add('loop', commands.loop, "loop prevention")
    option('state', nargs='?', **SWITCH_STATE)


def add_vlan(add):
    option = add('vlan-mode', commands.vlan_mode, "which kind of VLAN is active")
    option('mode', nargs='?', choices=('off', '8021q', 'port', 'mtu'))
    option('--uplink', type=int, metavar='PORT', help="uplink port for mode mtu")
    option = add('vlan', commands.vlan, "show or set 802.1Q VLANs")
    option('--vlan', type=int, metavar='ID')
    option('--vlan_name', '--name', type=pattern(r'[A-Za-z0-9_-]+', "name: letters, digits, - and _"))
    option('--vlan_member', '--member', type=port_list, metavar='PORTS', help="all member ports, tagged and untagged")
    option('--vlan_tagged', '--tagged', type=port_list_or_none, metavar='PORTS', help="those that are tagged, or none")
    option('--vlan_pvid', '--pvid', type=port_list, metavar='PORTS', help="ports that get this VLAN as PVID")
    option('--delete', action='store_true')
    add('pvid', commands.pvid, "show PVIDs")
    option = add('port-vlan', commands.port_vlan, "show or set port based VLANs")
    option('id', type=int, nargs='?')
    option('--ports', **PORT_LIST)
    option('--delete', action='store_true')


def add_qos(add):
    option = add('qos', commands.qos, "QoS mode and port priorities")
    option('--mode', choices=st.QOS_MODES)
    option('--ports', **PORT_LIST)
    option('--priority', type=int, choices=(1, 2, 3, 4), help="1 = lowest, 4 = highest")
    option = add('bandwidth', commands.bandwidth, "rate limits in kbit/s, 0 = unlimited")
    option('ports', nargs='?', **PORT_LIST)
    option('--ingress', type=int)
    option('--egress', type=int)
    option = add('storm', commands.storm, "storm control")
    option('ports', nargs='?', **PORT_LIST)
    option('--types', nargs='+', choices=st.STORM_TYPES, help="unicast means unknown unicast")
    option('--rate', type=int, help="kbit/s")
    option('--off', action='store_true')


def add_system(add):
    option = add('hostname', commands.hostname, "device description")
    option('name', nargs='?', type=pattern(r'[A-Za-z0-9-]{1,32}', "1-32 letters, digits and -"))
    option = add('ip', commands.ip, "management address")
    option('--dhcp', **SWITCH_STATE)
    option('--address', type=address)
    option('--mask', type=address)
    option('--gateway', type=address)
    option = add('passwd', commands.passwd, "change the password (asks for it)")
    option('--new-username', type=pattern(commands.PASSWORD_PATTERN, "1-16 letters, digits and _"))
    add('save', commands.save, "make the running configuration permanent")
    add('reboot', commands.reboot, "reboot the switch")
    option = add('backup', commands.backup, "download the configuration file")
    option('file')


# ---- main program ----

def find_switch(net, mac):
    """Returns (mac, discovery reply)"""
    found = net.discover(mac) or net.discover(mac)
    if mac and not found:
        raise SwitchError(f"no reply from switch {mac}")
    if len(found) != 1:
        for key, tlvs in found.items():
            details = parse_info(tlvs)
            print(key, details.get('name', ''), details.get('ip', ''), file=sys.stderr)
        raise SwitchError(f"found {len(found)} switches{', choose one with -s' if found else ''}")
    return next(iter(found.items()))


def connect(net, args):
    """The switch, logged in"""
    mac, reply = find_switch(net, args.switch_mac)
    net.set_switch(mac)
    reason = None if args.broadcast else net.use_unicast(reply)
    if reason:
        print("warning: the login is broadcast to the whole network, because the switch "
              f"cannot be addressed directly: {reason}", file=sys.stderr)
    password = args.password or os.environ.get('SMRT_PASSWORD') or getpass.getpass("Switch password: ")
    switch = Switch(net, args.username, password, args.dry_run)
    code = switch.login()
    if code:
        print(f"warning: login answered with {explain(code)}", file=sys.stderr)
    return switch


def run(switch, args):
    try:
        args.function(switch, args)
        if args.save and switch.written:
            commands.save(switch, args)
    finally:
        if switch.written and args.function is not commands.reboot:
            print("note: make changes permanent with the command save, "
                  "otherwise they may be lost on power-off", file=sys.stderr)


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=args.loglevel)
    try:
        with Network(args.interface) as net:
            run(connect(net, args), args)
    except commands.Cancelled:
        print("cancelled, nothing changed", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except (SwitchError, InterfaceProblem, ConnectionProblem, OSError) as e:
        print("Error:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
