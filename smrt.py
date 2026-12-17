#!/usr/bin/env python3

import argparse, getpass, logging, os, re, sys
from ipaddress import IPv4Address

import describe
import switch as sw
from loglevel import loglevel
from network import Network, InterfaceProblem, ConnectionProblem
from protocol import Protocol
from switch import Switch, SwitchError


def port_list(value):
    """1,2,5-8"""
    ports = []
    try:
        for part in filter(None, value.split(',')):
            first, _, last = part.partition('-')
            ports += range(int(first), int(last or first) + 1)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid port list: " + value)
    return ports


def on_off(value):
    if value not in ('on', 'off'):
        raise argparse.ArgumentTypeError("use on or off")
    return value == 'on'


def address(value):
    try:
        return str(IPv4Address(value))
    except ValueError:
        raise argparse.ArgumentTypeError("invalid address: " + value)


def pattern(regex, hint):
    def check(value):
        if not re.fullmatch(regex, value):
            raise argparse.ArgumentTypeError(hint)
        return value
    return check


def show(ports):
    return ','.join(map(str, ports)) or '-'


def flag(value):
    return 'on' if value else 'off'


def table(head, rows):
    rows = [list(map(str, r)) for r in [head, *rows]]
    widths = [max(map(len, c)) for c in zip(*rows)]
    for r in rows:
        print('  '.join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def print_human(tlvs, shown=None):
    """Every setting in a reply once; `shown` remembers them across replies"""
    shown = set() if shown is None else shown
    found = {}
    for dtype, value in tlvs:
        found.setdefault(dtype, []).append(value)
    for dtype, values in found.items():
        if dtype not in shown:
            shown.add(dtype)
            print('\n'.join(describe.lines(dtype, values)))


class Cancelled(Exception):
    pass


def confirm(args, question):
    if args.yes or args.dry_run:
        return
    try:
        if input(question + " Continue? [y/N] ").strip().lower() in ('y', 'yes', 'j', 'ja'):
            return
    except EOFError:
        pass
    raise Cancelled()


# ---- commands ----

def do_info(s, a):
    for k, v in s.info().items():
        print("%-10s %s" % (k, flag(v) if isinstance(v, bool) else v))


def do_check(s, a):
    """Read every setting and compare its layout with the known one. Changes nothing"""
    info = s.info()
    print("hardware: %s\nfirmware: %s\n" % (info.get('hardware'), info.get('firmware')))
    bad = 0
    for dtype in sorted([*sw.LAYOUT, sw.VLAN]):
        name = Protocol.ids_tp[dtype][1]
        try:
            values = s.get(dtype)
        except (SwitchError, ConnectionProblem) as e:
            result = ("n/a   not available on this switch" if dtype in sw.OPTIONAL else "FAIL  " + str(e))
        else:
            if dtype == sw.VLAN:
                good = all(len(v) > sw.VLAN_HEAD for v in values)
            else:
                good = values and all(len(v) == sw.LAYOUT[dtype][0] for v in values)
            result = ("ok    " if good else "FAIL  ") + ' '.join(v.hex() for v in values)
        bad += result.startswith("FAIL")
        print("%5d %-18s %s" % (dtype, name, result))
    print("\n%d problem(s). Nothing was changed." % bad)


def do_ports(s, a):
    table(["port", "state", "speed", "link", "flow", "flow now", "lag"],
          [[p['port'], flag(p['enabled']), p['speed'], p['link'], flag(p['flow']),
            flag(p['flow_actual']), p['lag'] or '-'] for p in s.ports()])


def do_port(s, a):
    if a.state is None and a.speed is None and a.flow is None:
        raise SwitchError("nothing to change, use --state, --speed or --flow")
    if a.state is False:
        confirm(a, "Port(s) %s will be disabled. If your computer is connected there, you lose access."
                % show(a.ports))
    s.set_port(a.ports, a.state, a.speed, a.flow)
    do_ports(s, a)


def do_lag(s, a):
    if a.group is not None:
        if a.delete == (a.ports is not None):
            raise SwitchError("use either --ports or --delete")
        s.set_lag(a.group, [] if a.delete else a.ports)
    table(["lag", "ports"], [[k, show(v)] for k, v in s.lags().items()])


def do_igmp(s, a):
    if a.state is not None:
        s.set_igmp(a.state)
    if a.suppression is not None:
        s.set_igmp_suppression(a.suppression)
    on, groups = s.igmp()
    print("igmp snooping", flag(on))
    if groups:
        table(["group", "vlan", "ports"], [[g, v, show(p)] for g, v, p in groups])


def do_stats(s, a):
    table(["port", "state", "link", "tx good", "tx bad", "rx good", "rx bad"],
          [[r[0], flag(r[1]), *r[2:]] for r in s.stats()])


def do_mirror(s, a):
    if a.off:
        s.set_mirror(None)
    elif a.to is not None:
        s.set_mirror(a.to, a.ingress, a.egress)
    elif a.ingress or a.egress:
        raise SwitchError("name the destination port with --to")
    m = s.mirror()
    print("mirror to port %d, ingress of %s, egress of %s" % (m[0], show(m[1]), show(m[2]))
          if m else "mirror off")


def do_cable(s, a):
    ports = s.check_ports(a.ports)
    confirm(a, "The test can interrupt the link of port(s) %s for a moment." % show(ports))
    rows = []
    for port in ports:
        state, metres, raw = s.cable_test(port)
        if a.dry_run:
            continue
        rows.append([port, state or '?', '?' if metres is None else metres,
                     ' '.join(v.hex(':') for v in raw) or '-'])
    if rows:
        table(["port", "state", "metres", "raw"], rows)
    if any(r[1] == '?' for r in rows):
        raise SwitchError("no readable test result for some ports")


def do_loop(s, a):
    if a.state is not None:
        s.set_loop_prevention(a.state)
    print("loop prevention", flag(s.loop_prevention()))


def do_vlan_mode(s, a):
    if a.mode:
        if a.mode != s.vlan_mode():
            confirm(a, "Changing the VLAN mode to %s discards the VLANs of the other modes." % a.mode)
        s.set_vlan_mode(a.mode, a.uplink)
    mode = s.vlan_mode()
    print("vlan mode", mode, "uplink port %d" % s.mtu_uplink() if mode == 'mtu' else '')


def do_vlan(s, a):
    if a.vlan is None:
        if a.delete or a.vlan_pvid or any(x is not None for x in (a.vlan_member, a.vlan_tagged, a.vlan_name)):
            raise SwitchError("--vlan ID is missing")
    elif a.delete:
        s.delete_vlan(a.vlan)
    else:
        if any(x is not None for x in (a.vlan_member, a.vlan_tagged, a.vlan_name)):
            s.set_vlan(a.vlan, a.vlan_member, a.vlan_tagged, a.vlan_name)
        if a.vlan_pvid:
            s.set_pvid(a.vlan, a.vlan_pvid)
    print("802.1Q VLAN", flag(s.vlan_mode() == '8021q'))
    table(["vlan", "name", "untagged", "tagged"],
          [[k, n or '-', show([p for p in m if p not in t]), show(t)]
           for k, (m, t, n) in sorted(s.vlans().items())])
    do_pvid(s, a)


def do_pvid(s, a):
    print("pvid:", '  '.join("%d=%d" % x for x in s.pvids().items()))


def do_port_vlan(s, a):
    if a.id is not None:
        if a.delete == (a.ports is not None):
            raise SwitchError("use either --ports or --delete")
        s.set_port_vlan(a.id, [] if a.delete else a.ports)
    print("port based VLAN", flag(s.vlan_mode() == 'port'))
    table(["vlan", "ports"], [[k, show(v)] for k, v in s.port_vlans().items() if v])


def do_qos(s, a):
    if (a.ports is None) != (a.priority is None):
        raise SwitchError("--ports and --priority belong together")
    if a.mode:
        s.set_qos_mode(a.mode)
    if a.ports:
        s.set_priority(a.ports, a.priority)
    mode, prio = s.qos()
    print("qos mode", {v: k for k, v in sw.QOS_MODES.items()}.get(mode, mode))
    print("priority (1 = lowest):", '  '.join("%d=%d" % x for x in prio.items()))


def do_bandwidth(s, a):
    if a.ports is not None:
        if a.ingress is None and a.egress is None:
            raise SwitchError("use --ingress and/or --egress")
        s.set_rate(a.ports, a.ingress, a.egress)
    table(["port", "ingress kbit/s", "egress kbit/s"],
          [[p, i or '-', e or '-'] for p, (i, e) in s.rates().items()])


def do_storm(s, a):
    if a.ports is not None:
        if a.off == bool(a.types):
            raise SwitchError("use either --types with --rate, or --off")
        s.set_storm(a.ports, a.types or [], a.rate)
    table(["port", "kbit/s", "types"], [[p, r or '-', ','.join(t) or '-'] for p, (r, t) in s.storm().items()])


def do_hostname(s, a):
    if a.name:
        s.set_system(name=a.name)
    if not a.dry_run:
        do_info(s, a)


def do_ip(s, a):
    if a.dhcp and (a.address or a.mask or a.gateway):
        raise SwitchError("--dhcp on and fixed addresses exclude each other")
    if a.dhcp is None and not (a.address or a.mask or a.gateway):
        return do_info(s, a)
    confirm(a, "The management address of the switch will change.")
    # a fixed address is ignored while DHCP is on
    new = s.set_system(dhcp=bool(a.dhcp), ip=a.address, mask=a.mask, gateway=a.gateway)
    if not a.dry_run:
        print("the switch now has %(ip)s/%(mask)s gateway %(gateway)s" % new, "(DHCP)" if new['dhcp'] else '')


def do_passwd(s, a):
    allowed = re.compile(r'[A-Za-z0-9_]{1,16}')
    new = os.environ.get('SMRT_NEW_PASSWORD') or getpass.getpass("New switch password: ")
    if not allowed.fullmatch(new):
        raise SwitchError("1-16 characters: letters, digits and underscore")
    if not os.environ.get('SMRT_NEW_PASSWORD') and getpass.getpass("Repeat: ") != new:
        raise SwitchError("the passwords differ")
    confirm(a, "The account of the switch will change. Without it only a factory reset helps.")
    s.set_password(a.new_username or s.username, new)
    if not a.dry_run:
        if s.login():
            raise SwitchError("the new login does not work; try the old one before you switch anything off")
        print("password changed, login with it works")


def do_save(s, a):
    s.save()
    s.written = False
    if not a.dry_run:
        print("save request accepted")


def do_reboot(s, a):
    confirm(a, "The switch will reboot; the network is down meanwhile and unsaved changes may be lost.")
    s.reboot()
    if not a.dry_run:
        print("reboot requested")


def do_backup(s, a):
    if a.dry_run:
        return s.command([(sw.CONFIG_FILE, b'')])
    data = s.backup()
    # the file holds the login of the switch
    fd = os.open(a.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    print("%d bytes written to %s" % (len(data), a.file))


def do_scan(s, a):
    numbers = sw.SCAN_ALL if a.all else sw.SCAN_QUICK
    passes = 2 if a.all else 3
    print("%d numbers, silent ones are asked %d times, at most %d minutes. Nothing is written."
          % (len(numbers), passes, len(numbers) * passes * 0.5 // 60 + 1), file=sys.stderr)
    live = sys.stderr.isatty()

    def progress(text):
        if live:
            print("\r" + text.ljust(40), end='', file=sys.stderr, flush=True)

    def clear():
        if live:
            print("\r" + ' ' * 40 + "\r", end='', file=sys.stderr, flush=True)
    answered, refused, shown = [], [], set()
    try:
        for number, code, tlvs in s.scan(numbers, passes, progress):
            if code:
                refused.append("%d (%d)" % (number, code))
                continue
            answered.append(number)
            if a.human:
                clear()
                # the requested setting first, then what came along with it
                print_human(sorted(tlvs, key=lambda x: x[0] != number) or [(number, b'')], shown)
                continue
            name = Protocol.ids_tp.get(number, ('', '*** unknown ***'))[1]
            # some answers bring other settings along
            own = [v.hex() for t, v in tlvs if t == number]
            other = ["%d=%s" % (t, v.hex()) for t, v in tlvs if t != number]
            clear()
            print("%5d 0x%04x %-18s %s" % (number, number, name, ' '.join(own) or '(empty)')
                  + ("  also " + ' '.join(other) if other else ''))
    except ConnectionProblem:
        clear()
        raise SwitchError("the switch stopped answering after number %s. If it stays silent, "
                          "switch it off and on again" % (answered[-1] if answered else numbers[0]))
    clear()
    unknown = [n for n in answered if n not in Protocol.ids_tp]
    print("\n%d numbers answered, %d refused%s, %d silent. Unknown: %s" % (
        len(answered), len(refused), ": " + ', '.join(refused) if refused else '',
        len(numbers) - len(answered) - len(refused), ', '.join(map(str, unknown)) or 'none'))


def do_get(s, a):
    """Raw read, output like the original smrt"""
    dtype = int(a.setting) if a.setting.isdigit() else Protocol.tp_ids.get(a.setting)
    if dtype is None:
        raise SwitchError("unknown setting. Known: " + ' '.join(Protocol.tp_ids))
    if dtype >> 8 in sw.ACTION_BLOCKS and dtype != sw.TOKEN:
        raise SwitchError("number %d is an action or a secret, not a setting; it is not queried" % dtype)
    header, tlvs = s.net.exchange(Protocol.GET, [(dtype, b'')])
    if header['error_code']:
        print("error code", header['error_code'])
    if a.human:
        return print_human(tlvs)
    for t, v in tlvs:
        print((t, Protocol.ids_tp.get(t, ('', 'unknown'))[1], v.hex(':')))


def build_parser():
    parser = argparse.ArgumentParser(description="Configure TP-Link Easy Smart switches")
    parser.add_argument('--switch-mac', '-s', help="not needed if there is only one switch")
    parser.add_argument('--broadcast', '-b', action='store_true',
                        help="send requests (with the login) to the whole network, as earlier versions did")
    parser.add_argument('--interface', '-i', help="network interface, e.g. eth0 or en0")
    parser.add_argument('--username', '-u', default='admin')
    parser.add_argument('--password', '-p', help="better: environment variable SMRT_PASSWORD, or wait for the prompt")
    parser.add_argument('--loglevel', '-l', type=loglevel, default='INFO')
    parser.add_argument('--dry-run', '-n', action='store_true', help="show what would be sent, change nothing")
    parser.add_argument('--yes', '-y', action='store_true', help="do not ask before risky changes")
    parser.add_argument('--save', action='store_true', help="save the configuration after a change")
    sub = parser.add_subparsers(dest='action', required=True, metavar='command')

    def add(name, func, help):
        p = sub.add_parser(name, help=help, description=help)
        p.set_defaults(func=func)
        return p

    add('info', do_info, "name, address, firmware")
    add('check', do_check, "read all settings and check that their format is known (changes nothing)")
    p = add('get', do_get, "raw value of one setting, by name or number")
    p.add_argument('setting')
    p.add_argument('--human', '-H', action='store_true', help="readable text instead of raw values")

    p = add('scan', do_scan, "look for undocumented settings (reads only)")
    p.add_argument('--human', '-H', action='store_true', help="readable text instead of raw values")
    p.add_argument('--all', action='store_true', help="also try numbers nobody has reported, takes minutes")

    add('ports', do_ports, "show ports")
    p = add('port', do_port, "enable or disable ports, set speed and flow control")
    p.add_argument('ports', type=port_list, help="e.g. 3 or 1,2,5-8")
    p.add_argument('--state', type=on_off, metavar='on|off')
    p.add_argument('--speed', choices=sw.SPEEDS)
    p.add_argument('--flow', type=on_off, metavar='on|off')
    p = add('lag', do_lag, "show or set port trunks")
    p.add_argument('group', type=int, nargs='?')
    p.add_argument('--ports', type=port_list)
    p.add_argument('--delete', action='store_true')
    p = add('igmp', do_igmp, "IGMP snooping")
    p.add_argument('state', type=on_off, nargs='?', metavar='on|off')
    p.add_argument('--suppression', type=on_off, metavar='on|off', help="report message suppression")

    add('stats', do_stats, "port statistics")
    p = add('mirror', do_mirror, "port mirroring")
    p.add_argument('--to', type=int, metavar='PORT', help="port that gets the copy")
    p.add_argument('--ingress', type=port_list, default=[], metavar='PORTS')
    p.add_argument('--egress', type=port_list, default=[], metavar='PORTS')
    p.add_argument('--off', action='store_true')
    p = add('cable', do_cable, "cable test")
    p.add_argument('ports', type=port_list, help="e.g. 3 or 1,2,5-8")
    p = add('loop', do_loop, "loop prevention")
    p.add_argument('state', type=on_off, nargs='?', metavar='on|off')

    p = add('vlan-mode', do_vlan_mode, "which kind of VLAN is active")
    p.add_argument('mode', nargs='?', choices=('off', '8021q', 'port', 'mtu'))
    p.add_argument('--uplink', type=int, help="uplink port for mode mtu")
    p = add('vlan', do_vlan, "show or set 802.1Q VLANs")
    p.add_argument('--vlan', type=int, metavar='ID')
    p.add_argument('--vlan_name', '--name',
                   type=pattern(r'[A-Za-z0-9_-]+', "name: letters, digits, - and _"))
    p.add_argument('--vlan_member', '--member', type=port_list, help="all member ports, tagged and untagged")
    p.add_argument('--vlan_tagged', '--tagged', type=port_list, help="those that are tagged")
    p.add_argument('--vlan_pvid', '--pvid', type=port_list, help="ports that get this VLAN as PVID")
    p.add_argument('--delete', action='store_true')
    add('pvid', do_pvid, "show PVIDs")
    p = add('port-vlan', do_port_vlan, "show or set port based VLANs")
    p.add_argument('id', type=int, nargs='?')
    p.add_argument('--ports', type=port_list)
    p.add_argument('--delete', action='store_true')

    p = add('qos', do_qos, "QoS mode and port priorities")
    p.add_argument('--mode', choices=sw.QOS_MODES)
    p.add_argument('--ports', type=port_list)
    p.add_argument('--priority', type=int, choices=(1, 2, 3, 4), help="1 = lowest, 4 = highest")
    p = add('bandwidth', do_bandwidth, "rate limits in kbit/s, 0 = unlimited")
    p.add_argument('ports', type=port_list, nargs='?')
    p.add_argument('--ingress', type=int)
    p.add_argument('--egress', type=int)
    p = add('storm', do_storm, "storm control")
    p.add_argument('ports', type=port_list, nargs='?')
    p.add_argument('--types', nargs='+', choices=sw.STORM_TYPES, help="unicast means unknown unicast")
    p.add_argument('--rate', type=int, help="kbit/s")
    p.add_argument('--off', action='store_true')

    p = add('hostname', do_hostname, "device description")
    p.add_argument('name', nargs='?', type=pattern(r'[A-Za-z0-9-]{1,32}', "1-32 letters, digits and -"))
    p = add('ip', do_ip, "management address")
    p.add_argument('--dhcp', type=on_off, metavar='on|off')
    p.add_argument('--address', type=address)
    p.add_argument('--mask', type=address)
    p.add_argument('--gateway', type=address)
    p = add('passwd', do_passwd, "change the password (asks for it)")
    p.add_argument('--new-username', type=pattern(r'[A-Za-z0-9_]{1,16}', "1-16 letters, digits and _"))
    add('save', do_save, "make the running configuration permanent")
    add('reboot', do_reboot, "reboot the switch")
    p = add('backup', do_backup, "download the configuration file")
    p.add_argument('file')
    return parser


def find_switch(net, mac):
    """Returns (mac, discovery reply)"""
    found = net.discover(mac) or net.discover(mac)
    if mac and not found:
        raise SwitchError("no reply from switch " + mac)
    if len(found) != 1:
        for key, tlvs in found.items():
            info = Switch.parse_info(tlvs)
            print(key, info.get('name', ''), info.get('ip', ''), file=sys.stderr)
        raise SwitchError("found %d switches%s" % (len(found), ", choose one with -s" if found else ""))
    return next(iter(found.items()))


def main(argv=None, network=Network):
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=args.loglevel)
    try:
        net = network(args.interface, "00:00:00:00:00:00")
        mac, reply = find_switch(net, args.switch_mac and args.switch_mac.lower().replace('-', ':'))
        net.set_switch_mac(mac)
        if not args.broadcast:
            reason = net.use_unicast(reply)
            if reason:
                print("warning: the login is broadcast to the whole network, because the switch "
                      "cannot be addressed directly: " + reason, file=sys.stderr)
        password = args.password or os.environ.get('SMRT_PASSWORD') or getpass.getpass("Switch password: ")
        s = Switch(net, args.username, password, args.dry_run)
        code = s.login()
        if code:
            print("warning: login answered with " + s.explain(code), file=sys.stderr)
        try:
            args.func(s, args)
        finally:
            if s.written and not args.save and args.action != 'reboot':
                print("note: make changes permanent with the command save, "
                      "otherwise they may be lost on power-off", file=sys.stderr)
        if args.save and s.written:
            do_save(s, args)
    except Cancelled:
        print("cancelled, nothing changed")
        return 1
    except (SwitchError, InterfaceProblem, ConnectionProblem, OSError) as e:
        print("Error:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
