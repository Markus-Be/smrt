"""What the commands of smrt.py do. Each one gets the switch and the parsed arguments"""
import getpass
import os
import re
import sys

import describe
import protocol
import settings as st
from network import ConnectionProblem
from switch import SCAN_TIMEOUT, SwitchError, explain

PASSWORD_PATTERN = r'[A-Za-z0-9_]{1,16}'


class Cancelled(Exception):
    pass


# ---- input and output ----

def confirm(args, question):
    if args.yes or args.dry_run:
        return
    try:
        answer = input(question + " Continue? [y/N] ")
    except EOFError:
        answer = ''
    if answer.strip().lower() not in ('y', 'yes', 'j', 'ja'):
        raise Cancelled()


def given(*values):
    return any(value is not None for value in values)


def port_text(ports):
    return ','.join(map(str, ports)) or '-'


def on_text(value):
    return 'on' if value else 'off'


def print_table(head, rows):
    rows = [[str(cell) for cell in row] for row in (head, *rows)]
    widths = [max(map(len, column)) for column in zip(*rows)]
    for row in rows:
        print('  '.join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


# ---- reading everything ----

def info(switch, args):
    for key, value in switch.info().items():
        print(f"{key:10} {on_text(value) if isinstance(value, bool) else value}")


def check(switch, args):
    """Compares the layout of every setting with the known one"""
    reported = switch.info()
    print(f"hardware: {reported.get('hardware')}\nfirmware: {reported.get('firmware')}\n")
    problems = 0
    for number in sorted([*st.LAYOUT, st.VLAN]):
        verdict, text = check_setting(switch, number)
        problems += verdict == 'FAIL'
        print(f"{number:5} {st.NAMES[number]:18} {verdict:5} {text}")
    print(f"\n{problems} problem(s). Nothing was changed.")


def check_setting(switch, number):
    try:
        values = switch.get(number)
    except (SwitchError, ConnectionProblem) as e:
        return ('n/a', "not available on this switch") if number in st.OPTIONAL else ('FAIL', str(e))
    if number == st.VLAN:  # no entries while another VLAN mode is active
        known = all(len(value) > st.VLAN_HEAD for value in values)
    elif number == st.PORT_VLAN:
        known = all(len(value) == st.LAYOUT[number].size for value in values)
    else:
        known = values and all(len(value) == st.LAYOUT[number].size for value in values)
    return 'ok' if known else 'FAIL', ' '.join(value.hex() for value in values)


def get(switch, args):
    number = int(args.setting) if args.setting.isdecimal() else st.NUMBERS.get(args.setting)
    if number is None:
        raise SwitchError(f"unknown setting. Known: {' '.join(n for n in st.NUMBERS if st.is_readable(st.NUMBERS[n]))}")
    if not st.is_readable(number):
        raise SwitchError(f"number {number} is an action or a secret, not a setting; it is not queried")
    header, tlvs = switch.net.exchange(protocol.GET, [(number, b'')])
    if header['error_code']:
        raise SwitchError(explain(header['error_code']))
    if args.human:
        print(*describe.reply_lines(tlvs), sep='\n')
        return
    for received, value in tlvs:
        print((received, st.NAMES.get(received, 'unknown'), value.hex(':')))


class StatusLine:
    """One line on the terminal that is overwritten again and again"""
    WIDTH = 40

    def __init__(self):
        self.live = sys.stderr.isatty()

    def show(self, text, end=''):
        if self.live:
            print('\r' + text.ljust(self.WIDTH), end=end, file=sys.stderr, flush=True)

    def clear(self):
        self.show('', end='\r')


def scan(switch, args):
    numbers, passes = (st.SCAN_ALL, 2) if args.all else (st.SCAN_QUICK, 3)
    minutes = int(len(numbers) * passes * SCAN_TIMEOUT // 60) + 1
    print(f"{len(numbers)} numbers, silent ones are asked {passes} times, at most {minutes} minutes. "
          "Nothing is written.", file=sys.stderr)
    status = StatusLine()
    answered, refused, shown = [], [], set()
    try:
        for number, code, tlvs in switch.scan(numbers, passes, status.show):
            if code:
                refused.append(f"{number} ({code})")
                continue
            answered.append(number)
            # the requested setting first, then what came along with it
            tlvs.sort(key=lambda tlv, wanted=number: tlv[0] != wanted)
            status.clear()
            if args.human:
                for line in describe.reply_lines(tlvs or [(number, b'')], shown):
                    print(line)
                shown.update(received for received, _ in tlvs)
            else:
                print(raw_line(number, tlvs))
    except ConnectionProblem:
        last = answered[-1] if answered else 'none'
        raise SwitchError(f"the switch stopped answering, last answer: number {last}. "
                          "If it stays silent, switch it off and on again") from None
    finally:
        status.clear()
    unknown = [str(number) for number in answered if number not in st.NAMES]
    print(f"\n{len(answered)} numbers answered, {len(refused)} refused"
          f"{': ' if refused else ''}{', '.join(refused)}, {len(numbers) - len(answered) - len(refused)} silent. "
          f"Unknown: {', '.join(unknown) or 'none'}")


def raw_line(number, tlvs):
    own = ' '.join(value.hex() for received, value in tlvs if received == number) or '(empty)'
    other = ' '.join(f"{received}={value.hex()}" for received, value in tlvs if received != number)
    name = st.NAMES.get(number, '*** unknown ***')
    return f"{number:5} 0x{number:04x} {name:18} {own}{'  also ' if other else ''}{other}"


# ---- ports ----

def ports(switch, args):
    print_table(["port", "state", "speed", "link", "flow", "flow now", "lag"],
                [[port.number, on_text(port.enabled), port.speed, port.link, on_text(port.flow),
                  on_text(port.flow_actual), port.lag or '-'] for port in switch.ports()])


def port(switch, args):
    if not given(args.state, args.speed, args.flow):
        raise SwitchError("nothing to change, use --state, --speed or --flow")
    if args.state is False:
        confirm(args, f"Port(s) {port_text(args.ports)} will be disabled. "
                      "If your computer is connected there, you lose access.")
    switch.set_port(args.ports, args.state, args.speed, args.flow)
    ports(switch, args)


def lag(switch, args):
    change_group(args, args.group, switch.set_lag)
    print_table(["lag", "ports"], [[group, port_text(members)] for group, members in switch.lags().items()])


def change_group(args, group, change):
    """Common to LAGs and port based VLANs"""
    if group is None:
        if args.delete or args.ports:
            raise SwitchError("the number of the group is missing")
        return
    if args.delete == (args.ports is not None):
        raise SwitchError("use either --ports or --delete")
    change(group, args.ports or [])


def igmp(switch, args):
    if args.state is not None:
        switch.set_igmp(args.state)
    if args.suppression is not None:
        switch.set_igmp_suppression(args.suppression)
    enabled = switch.igmp()
    print("igmp snooping", on_text(enabled))
    if enabled:
        print(*describe.lines(st.IGMP_GROUPS, switch.get(st.IGMP_GROUPS)), sep='\n')


# ---- monitoring ----

def stats(switch, args):
    print_table(["port", "state", "link", "tx good", "tx bad", "rx good", "rx bad"],
                [[number, on_text(enabled), *rest] for number, enabled, *rest in switch.stats()])


def mirror(switch, args):
    if args.off and (given(args.to) or args.ingress or args.egress):
        raise SwitchError("--off excludes the other options")
    if args.off:
        switch.mirror_off()
    elif args.to is not None:
        switch.set_mirror(args.to, args.ingress, args.egress)
    elif args.ingress or args.egress:
        raise SwitchError("name the destination port with --to")
    now = switch.mirror()
    print(f"mirror to port {now.target}, ingress of {port_text(now.ingress)}, egress of {port_text(now.egress)}"
          if now else "mirror off")


def cable(switch, args):
    tested = switch.check_ports(args.ports)
    confirm(args, f"The test can interrupt the link of port(s) {port_text(tested)} for a moment.")
    results = [(number, switch.cable_test(number)) for number in tested]
    if args.dry_run:
        return
    print_table(["port", "state", "metres", "raw"],
                [[number, result.state or '?', '?' if result.metres is None else result.metres,
                  ' '.join(value.hex(':') for value in result.raw) or '-'] for number, result in results])
    if not all(result.state for _, result in results):
        raise SwitchError("no readable test result for some ports")


def loop(switch, args):
    if args.state is not None:
        switch.set_loop_prevention(args.state)
    print("loop prevention", on_text(switch.loop_prevention()))


# ---- VLAN ----

def vlan_mode(switch, args):
    if args.mode:
        if args.mode != switch.vlan_mode():
            confirm(args, f"Changing the VLAN mode to {args.mode} discards the VLANs of the other modes.")
        switch.set_vlan_mode(args.mode, args.uplink)
    elif args.uplink is not None:
        raise SwitchError("--uplink belongs to mode mtu")
    mode = switch.vlan_mode()
    print(f"vlan mode {mode}" + (f", uplink port {switch.mtu_uplink()}" if mode == 'mtu' else ''))


def vlan(switch, args):
    changed = given(args.vlan_member, args.vlan_tagged, args.vlan_name)
    if args.vlan is None:
        if changed or args.vlan_pvid or args.delete:
            raise SwitchError("--vlan ID is missing")
    elif args.delete:
        if changed or args.vlan_pvid:
            raise SwitchError("--delete excludes the other options")
        switch.delete_vlan(args.vlan)
    else:
        if changed:
            switch.set_vlan(args.vlan, args.vlan_member, args.vlan_tagged, args.vlan_name)
        if args.vlan_pvid:
            switch.set_pvid(args.vlan, args.vlan_pvid)
    print("802.1Q VLAN", on_text(switch.vlan_mode() == '8021q'))
    print_table(["vlan", "name", "untagged", "tagged"],
                [[number, entry.name or '-', port_text([p for p in entry.members if p not in entry.tagged]),
                  port_text(entry.tagged)] for number, entry in switch.vlans().items()])
    pvid(switch, args)


def pvid(switch, args):
    print("pvid:", '  '.join(f"{number}={vlan_id}" for number, vlan_id in switch.pvids().items()))


def port_vlan(switch, args):
    change_group(args, args.id, switch.set_port_vlan)
    print("port based VLAN", on_text(switch.vlan_mode() == 'port'))
    print_table(["vlan", "ports"], [[number, port_text(members)]
                                    for number, members in switch.port_vlans().items() if members])


# ---- QoS ----

def qos(switch, args):
    if given(args.ports) != given(args.priority):
        raise SwitchError("--ports and --priority belong together")
    if args.mode:
        switch.set_qos_mode(args.mode)
    if args.ports:
        switch.set_priority(args.ports, args.priority)
    print("qos mode", switch.qos_mode())
    print("priority (1 = lowest):", '  '.join(f"{number}={value}" for number, value in switch.priorities().items()))


def bandwidth(switch, args):
    if given(args.ports) != given(args.ingress, args.egress):
        raise SwitchError("name ports and --ingress and/or --egress")
    if args.ports:
        switch.set_rate(args.ports, args.ingress, args.egress)
    print_table(["port", "ingress kbit/s", "egress kbit/s"],
                [[number, ingress or '-', egress or '-'] for number, (ingress, egress) in switch.rates().items()])


def storm(switch, args):
    if args.ports:
        if args.off == bool(args.types) or args.off and given(args.rate):
            raise SwitchError("use either --types with --rate, or --off")
        switch.set_storm(args.ports, args.types or [], args.rate)
    elif args.off or given(args.types, args.rate):
        raise SwitchError("the ports are missing")
    print_table(["port", "kbit/s", "types"],
                [[number, rate or '-', ','.join(types) or '-'] for number, (rate, types) in switch.storm().items()])


# ---- system ----

def hostname(switch, args):
    if args.name:
        switch.set_system(name=args.name)
    info(switch, args)


def ip(switch, args):
    fixed = given(args.address, args.mask, args.gateway)
    if args.dhcp and fixed:
        raise SwitchError("--dhcp on and fixed addresses exclude each other")
    if fixed or args.dhcp is not None:
        confirm(args, "The management address of the switch will change.")
        # the switch ignores a fixed address while DHCP is on
        switch.set_system(dhcp=bool(args.dhcp), ip=args.address, mask=args.mask, gateway=args.gateway)
    info(switch, args)


def passwd(switch, args):
    new = os.environ.get('SMRT_NEW_PASSWORD')
    if not new:
        new = getpass.getpass("New switch password: ")
        if getpass.getpass("Repeat: ") != new:
            raise SwitchError("the passwords differ")
    if not re.fullmatch(PASSWORD_PATTERN, new):
        raise SwitchError("1-16 characters: letters, digits and underscore")
    confirm(args, "The account of the switch will change. Without it only a factory reset helps.")
    switch.set_account(args.new_username or switch.username, new)
    if args.dry_run:
        return
    if switch.login():
        raise SwitchError("the new login does not work. Do not save; switching the switch off and on "
                          "brings the old one back")
    print("password changed, login with it works")


def save(switch, args):
    switch.save()
    if not args.dry_run:
        print("save request accepted")


def reboot(switch, args):
    confirm(args, "The switch will reboot; the network is down meanwhile and unsaved changes may be lost.")
    switch.reboot()
    if not args.dry_run:
        print("reboot requested")


def backup(switch, args):
    data = switch.backup()
    if args.dry_run:
        return
    # only for the owner: the file holds the login of the switch
    with os.fdopen(os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as file:
        file.write(data)
    print(f"{len(data)} bytes written to {args.file}")
