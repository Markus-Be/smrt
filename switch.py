"""Typed reads and writes for the settings of one switch.

Older hardware may differ from the documented layouts, so a write
    1. reads the setting first and refuses if its rows do not have the known size,
    2. checks the error code of the reply,
    3. reads the setting again and compares it.
"""
import struct
import time
from ipaddress import IPv4Address, IPv4Interface
from typing import NamedTuple

import protocol
import settings as st
from binary import from_cstring, mac_to_str, mask_to_ports, ports_to_mask, to_cstring
from network import ConnectionProblem

READ_ATTEMPTS = 3
SCAN_TIMEOUT = 0.5
SCAN_ALIVE_CHECK = 16  # after so many silent numbers
MOVE_ATTEMPTS = 8
BACKUP_ROUNDS = 6  # the config file is downloaded this often, see backup()
MAX_VLAN = 4094
VLAN_MODES = {'8021q': st.VLAN_MODE, 'port': st.PORT_VLAN_MODE, 'mtu': st.MTU_VLAN}


class SwitchError(Exception):
    pass


class Port(NamedTuple):
    number: int
    enabled: bool
    lag: int
    speed: str
    link: str
    flow: bool
    flow_actual: bool


class Vlan(NamedTuple):
    members: list
    tagged: list
    name: str


class Mirror(NamedTuple):
    target: int
    ingress: list
    egress: list


class CableTest(NamedTuple):
    state: str      # None if the answer cannot be read
    metres: int
    raw: list


def explain(code):
    return f"error {code} ({st.ERRORS.get(code, 'unknown')})"


def parse_info(tlvs):
    """Discovery reply as a dictionary with the entries that the switch reported"""
    raw = {number: value for number, value in tlvs if value}
    info = {}
    for number, key in ((st.MODEL, 'model'), (st.HOSTNAME, 'name'), (st.FIRMWARE, 'firmware'),
                        (st.HARDWARE, 'hardware')):
        if number in raw:
            info[key] = from_cstring(raw[number])
    if st.MAC in raw:
        info['mac'] = mac_to_str(raw[st.MAC])
    for number, key in ((st.IP, 'ip'), (st.MASK, 'mask'), (st.GATEWAY, 'gateway')):
        if len(raw.get(number, b'')) == 4:
            info[key] = str(IPv4Address(raw[number]))
    for number, key in ((st.DHCP, 'dhcp'), (st.AUTO_SAVE, 'auto_save')):
        if number in raw:
            info[key] = raw[number] != b'\x00'
    return info


def round_rate(rate):
    """The switch only knows multiples of 64 kbit/s; 0 means unlimited"""
    if not 0 <= rate <= st.MAX_RATE:
        raise SwitchError(f"rate must be 0-{st.MAX_RATE} kbit/s")
    return max(st.RATE_STEP, rate // st.RATE_STEP * st.RATE_STEP) if rate else 0


class Switch:
    def __init__(self, net, username, password, dry_run=False, log=print):
        self.net, self.dry_run, self.log = net, dry_run, log
        self.set_credentials(username, password)
        self.unicast = net.switch_ip is not None
        self.written = False  # something was changed and not saved yet
        self._num_ports = None

    def set_credentials(self, username, password):
        try:
            self.username = username
            self.credentials = [(st.USERNAME, to_cstring(username)), (st.PASSWORD, to_cstring(password))]
        except UnicodeEncodeError:
            raise SwitchError("user name and password can only have ASCII characters") from None

    # ---- requests ----

    def get(self, number):
        """Values of one setting. Only reads are repeated when a packet gets lost"""
        for _ in range(READ_ATTEMPTS):
            try:
                header, tlvs = self.net.exchange(protocol.GET, [(number, b'')], seconds=3)
                break
            except ConnectionProblem as e:
                problem = e
        else:
            raise ConnectionProblem(f"setting {number}: {problem}")
        if header['error_code']:
            raise SwitchError(f"switch refused to read setting {number}: {explain(header['error_code'])}")
        return [value for n, value in tlvs if n == number and value]

    def rows(self, number):
        """All rows of a setting, {key: value} (key 0 for settings with one row)"""
        layout = st.LAYOUT[number]
        found = {}
        for value in self.get(number):
            if len(value) != layout.size:
                raise SwitchError(f"setting {number} has {len(value)} bytes per row on this switch, expected "
                                  f"{layout.size} ({value.hex(':')}); nothing was changed")
            found[value[0] if layout.keyed else 0] = value
        if not found:
            raise SwitchError(f"the switch does not report setting {number}")
        return dict(sorted(found.items()))

    def row(self, number):
        """The value of a setting with one row"""
        return self.rows(number)[0]

    def login(self):
        """Returns the error code, 0 = accepted"""
        self.net.exchange(protocol.GET, [(st.TOKEN, b'')])
        header, _ = self.net.exchange(protocol.SET, self.credentials)
        return header['error_code']

    def command(self, tlvs, seconds=10):
        """One authenticated request, returns the values of the reply. Never repeated"""
        if self.dry_run:
            for number, value in tlvs:
                shown = '(hidden)' if number in st.SECRETS and value else value.hex(':') or '(empty)'
                self.log(f"dry run, would send: type {number} value {shown}")
            return []
        self.net.exchange(protocol.GET, [(st.TOKEN, b'')])
        try:
            header, reply = self.net.exchange(protocol.SET, self.credentials + tlvs, seconds)
        except ConnectionProblem as e:
            raise ConnectionProblem(f"{e}; the request may have been carried out or not") from None
        if header['error_code']:
            raise SwitchError(f"switch refused the request: {explain(header['error_code'])}")
        return reply

    def change(self, tlvs):
        """Returns whether there is something to verify, which is not so in a dry run"""
        self.command(tlvs)
        if self.dry_run:
            return False
        self.written = True
        return True

    def put(self, number, values, ignore=()):
        """Write rows one by one, then compare. `ignore`: bytes the switch sets itself"""
        self.rows(number)  # refuses an unknown layout
        if not all([self.change([(number, value)]) for value in values]):
            return
        keyed = st.LAYOUT[number].keyed
        after = self.rows(number)

        def relevant(row):
            return [byte for i, byte in enumerate(row) if i not in ignore]
        for value in values:
            got = after.get(value[0] if keyed else 0)
            if got is None and not any(value[1:]):
                continue  # a removed group may vanish from the list
            if got is None or relevant(got) != relevant(value):
                raise SwitchError("the switch accepted the request, but reports "
                                  f"{got.hex(':') if got else 'nothing'} instead of {value.hex(':')}")

    def scan(self, numbers, passes, progress):
        """Read requests only. Yields (number, error code, [(type, value)]) of every answer.

        Single packets do get lost, so silent numbers are asked again in later passes.
        """
        for number in numbers:
            if not st.is_readable(number):
                raise SwitchError(f"number {number} is not a setting")
        for turn in range(1, passes + 1):
            silent = []
            for count, number in enumerate(numbers, start=1):
                progress(f"pass {turn} of {passes}: {count} of {len(numbers)}")
                try:
                    header, tlvs = self.net.exchange(protocol.GET, [(number, b'')], SCAN_TIMEOUT)
                    yield number, header['error_code'], tlvs
                except ConnectionProblem:
                    silent.append(number)
                    # silence is normal for an unknown number; make sure that it is only that
                    if len(silent) % SCAN_ALIVE_CHECK == 0:
                        self.get(st.PORT)
            numbers = silent

    # ---- ports ----

    @property
    def num_ports(self):
        if self._num_ports is None:
            self._num_ports = len(self.rows(st.PORT))
        return self._num_ports

    def check_ports(self, ports):
        bad = [port for port in ports if not 1 <= port <= self.num_ports]
        if bad or not ports:
            raise SwitchError(f"invalid port(s) {bad or '(none)'}, this switch has 1-{self.num_ports}")
        return sorted(set(ports))

    def ports(self):
        return [Port(number, state == 1, lag, st.SPEED_NAMES.get(speed, speed),
                     st.SPEED_NAMES.get(link, link), flow == 1, flow_actual == 1)
                for number, state, lag, speed, link, flow, flow_actual in self.rows(st.PORT).values()]

    def set_port(self, ports, enabled=None, speed=None, flow=None):
        """None keeps what is set"""
        before = self.rows(st.PORT)
        values = []
        for port in self.check_ports(ports):
            _, old_state, _, old_speed, _, old_flow, _ = before[port]
            new_state = old_state if enabled is None else enabled
            new_speed = old_speed if speed is None else st.SPEEDS[speed]
            new_flow = old_flow if flow is None else flow
            if new_flow and new_speed not in (st.SPEEDS['auto'], st.SPEEDS['1000full']):
                raise SwitchError(f"port {port}: flow control needs speed auto or 1000full (add --flow off)")
            values.append(bytes([port, new_state, 0, new_speed, 0, new_flow, 0]))
        self.put(st.PORT, values, ignore=(2, 4, 6))

    def lags(self):
        return self.port_groups(st.LAG)

    def set_lag(self, group, ports):
        """No ports: remove the group"""
        if ports and not 2 <= len(self.check_ports(ports)) <= 4:
            raise SwitchError("a LAG needs two to four ports")
        existing = self.lags()
        if group not in existing:
            raise SwitchError(f"this switch has the LAGs {', '.join(map(str, existing))}")
        self.put(st.LAG, [struct.pack('!BI', group, ports_to_mask(ports))])

    def port_groups(self, number):
        return {key: mask_to_ports(struct.unpack('!BI', value)[1]) for key, value in self.rows(number).items()}

    def igmp(self):
        return self.row(st.IGMP) == b'\x01'

    def set_igmp(self, enabled):
        self.put(st.IGMP, [bytes([enabled])])

    def set_igmp_suppression(self, enabled):
        self.put(st.IGMP_SUPPRESSION, [bytes([enabled])])

    # ---- monitoring ----

    def stats(self):
        """[(port, enabled, link, sent, sent bad, received, received bad)]"""
        return [(port, state == 1, st.SPEED_NAMES.get(link, link), *counters)
                for port, state, link, *counters in
                (struct.unpack('!BBBIIII', value) for value in self.rows(st.STATS).values())]

    def mirror(self):
        """None if it is off"""
        enabled, target, ingress, egress = struct.unpack('!BBII', self.row(st.MIRROR))
        return Mirror(target, mask_to_ports(ingress), mask_to_ports(egress)) if enabled else None

    def set_mirror(self, target, ingress=(), egress=()):
        self.check_ports([target, *ingress, *egress])
        if target in (*ingress, *egress):
            raise SwitchError("the destination port cannot be mirrored itself")
        if not ingress and not egress:
            raise SwitchError("name the mirrored ports with --ingress and/or --egress")
        self.put(st.MIRROR, [struct.pack('!BBII', 1, target, ports_to_mask(ingress), ports_to_mask(egress))])

    def mirror_off(self):
        self.put(st.MIRROR, [bytes(st.LAYOUT[st.MIRROR].size)])

    def cable_test(self, port):
        """Format from https://github.com/philippechataignon/smrt/pull/12"""
        reply = self.command([(st.CABLE, struct.pack('!BBI', port, 1, 0))], seconds=15)
        raw = [value for number, value in reply if number == st.CABLE]
        for value in raw:
            if len(value) >= 3 and value[0] == port:
                state = st.CABLE_STATES.get(value[1], f"unknown ({value[1]})")
                return CableTest(state, int.from_bytes(value[2:], 'big'), raw)
        return CableTest(None, None, raw)

    def loop_prevention(self):
        return self.row(st.LOOP) == b'\x01'

    def set_loop_prevention(self, enabled):
        self.put(st.LOOP, [bytes([enabled])])

    # ---- VLAN ----

    def vlan_mode(self):
        for mode, number in VLAN_MODES.items():
            if self.row(number)[0]:
                return mode
        return 'off'

    def set_vlan_mode(self, mode, uplink=None):
        """The switch turns the previous mode off when another one is turned on"""
        old = self.vlan_mode()
        if mode == 'mtu':
            if uplink is None:
                raise SwitchError("mode mtu needs --uplink PORT")
            self.put(st.MTU_VLAN, [bytes([1, *self.check_ports([uplink])])])
        elif mode == old:
            return
        elif mode != 'off':
            self.put(VLAN_MODES[mode], [b'\x01'])
        elif old == 'mtu':
            self.put(st.MTU_VLAN, [b'\x00\x01'], ignore=(1,))  # the uplink port does not matter any more
        else:
            self.put(VLAN_MODES[old], [b'\x00'])
        if self.dry_run:
            return
        new = self.vlan_mode()
        if new != mode:
            raise SwitchError(f"the switch now reports VLAN mode {new}")

    def need_mode(self, mode):
        """The switch accepts such writes in another mode without an error, but forgets them"""
        current = self.vlan_mode()
        if current != mode:
            raise SwitchError(f"this needs VLAN mode {mode}, current mode is {current} (see command vlan-mode)")

    def vlans(self):
        found = {}
        for value in self.get(st.VLAN):
            if len(value) < st.VLAN_HEAD:
                raise SwitchError(f"unexpected VLAN entry {value.hex(':')}")
            vlan, members, tagged = struct.unpack('!HII', value[:st.VLAN_HEAD])
            found[vlan] = Vlan(mask_to_ports(members), mask_to_ports(tagged), from_cstring(value[st.VLAN_HEAD:]))
        return dict(sorted(found.items()))

    def set_vlan(self, number, members=None, tagged=None, name=None):
        """None keeps what is set. Tagged ports become members"""
        self.need_mode('8021q')
        if not 1 <= number <= MAX_VLAN:
            raise SwitchError(f"VLAN id must be 1-{MAX_VLAN}")
        old = self.vlans().get(number, Vlan([], [], ''))
        if members is None:
            members = old.members
        if tagged is None:
            tagged = [port for port in old.tagged if port in members]
        new = Vlan(self.check_ports([*members, *tagged]), sorted(set(tagged)), old.name if name is None else name)
        if not self.write_vlan(number, new):
            return
        got = self.vlans().get(number)
        if got != new:
            raise SwitchError(f"the switch accepted the request, but reports {got} instead of {new}")

    def delete_vlan(self, number):
        self.need_mode('8021q')
        if number == 1:
            raise SwitchError("VLAN 1 cannot be deleted")
        self.need_vlan(number)
        if self.write_vlan(number, Vlan([], [], '')) and number in self.vlans():
            raise SwitchError(f"the switch accepted the request, but VLAN {number} still exists")

    def write_vlan(self, number, vlan):
        return self.change([(st.VLAN, struct.pack('!HII', number, ports_to_mask(vlan.members),
                                                  ports_to_mask(vlan.tagged)) + to_cstring(vlan.name))])

    def need_vlan(self, number):
        if number not in self.vlans():
            raise SwitchError(f"there is no VLAN {number}")

    def pvids(self):
        return dict(struct.unpack('!BH', value) for value in self.rows(st.PVID).values())

    def set_pvid(self, vlan, ports):
        self.need_mode('8021q')
        if not self.dry_run:  # there it may be a VLAN that would have been created just before
            self.need_vlan(vlan)
        self.put(st.PVID, [struct.pack('!BH', port, vlan) for port in self.check_ports(ports)])

    def port_vlans(self):
        """{id: ports}; there are none while another mode is active"""
        return self.port_groups(st.PORT_VLAN) if self.get(st.PORT_VLAN) else {}

    def set_port_vlan(self, number, ports):
        """No ports: remove the VLAN"""
        self.need_mode('port')
        if not 2 <= number <= self.num_ports:
            raise SwitchError(f"port based VLAN id must be 2-{self.num_ports}")
        if ports:
            self.check_ports(ports)
        self.put(st.PORT_VLAN, [struct.pack('!BI', number, ports_to_mask(ports))])

    def mtu_uplink(self):
        return self.row(st.MTU_VLAN)[1]

    # ---- QoS ----

    def qos_mode(self):
        mode = self.row(st.QOS_MODE)[0]
        return {number: name for name, number in st.QOS_MODES.items()}.get(mode, mode)

    def set_qos_mode(self, mode):
        self.put(st.QOS_MODE, [bytes([st.QOS_MODES[mode]])])

    def priorities(self):
        """{port: 1 (lowest) to 4}"""
        return {port: value + 1 for port, value in self.rows(st.QOS_PRIORITY).values()}

    def set_priority(self, ports, priority):
        changed = dict.fromkeys(self.check_ports(ports), priority)
        if self.qos_mode() != 'port':
            self.log("note: the QoS mode is not port; the switch may ignore port priorities")
        new = {**self.priorities(), **changed}
        # like the vendor utility: one request with a row for every port
        if self.change([(st.QOS_PRIORITY, bytes([port, value - 1])) for port, value in new.items()]):
            got = self.priorities()
            if got != new:
                raise SwitchError(f"the switch accepted the request, but reports the priorities {got}")

    def rates(self):
        """{port: (ingress, egress)} in kbit/s, 0 = unlimited"""
        ingress, egress = ({port: struct.unpack('!BBI', value)[2] for port, value in self.rows(number).items()}
                           for number in (st.RATE_IN, st.RATE_OUT))
        return {port: (ingress[port], egress[port]) for port in ingress}

    def set_rate(self, ports, ingress=None, egress=None):
        """None keeps what is set"""
        ports = self.check_ports(ports)
        if ingress:
            storm = self.storm()
            if any(storm[port][0] for port in ports):
                raise SwitchError("storm control and an ingress limit exclude each other; "
                                  "turn storm control off first")
        if egress and any(port.flow for port in self.ports() if port.number in ports):
            self.log("note: TP-Link recommends to disable flow control on ports with an egress limit")
        for number, rate in ((st.RATE_IN, ingress), (st.RATE_OUT, egress)):
            if rate is not None:
                rounded = self.round_rate(rate)
                self.put(number, [struct.pack('!BBI', port, rounded > 0, rounded) for port in ports], ignore=(1,))

    def round_rate(self, rate):
        rounded = round_rate(rate)
        if rounded != rate:
            self.log(f"note: rate {rate} is rounded to {rounded} kbit/s (steps of {st.RATE_STEP})")
        return rounded

    def storm(self):
        """{port: (limit in kbit/s or 0, [types])}"""
        found = {}
        for value in self.rows(st.STORM).values():
            port, _, *flags, rate = struct.unpack('!BBBBBI', value)
            types = [name for name, flag in zip(st.STORM_TYPES, flags) if flag]
            found[port] = (rate, types) if rate and types else (0, [])
        return found

    def set_storm(self, ports, types, rate):
        """No types: turn it off"""
        ports = self.check_ports(ports)
        if types:
            rates = self.rates()
            if any(rates[port][0] for port in ports):
                raise SwitchError("storm control and an ingress limit exclude each other; remove the limit first")
            if not rate:
                raise SwitchError("storm control needs --rate")
        rounded = self.round_rate(rate) if types else 0
        flags = [name in types for name in st.STORM_TYPES]
        self.put(st.STORM, [struct.pack('!BBBBBI', port, bool(types), *flags, rounded) for port in ports],
                 ignore=(1,))

    # ---- system ----

    def info(self):
        _, tlvs = self.net.exchange(protocol.DISCOVERY, [])
        return parse_info(tlvs)

    def set_system(self, **changes):
        """Name and address settings are always written as a group. Returns the new state"""
        old = self.info()
        missing = [key for key in ('name', 'dhcp', 'ip', 'mask', 'gateway') if key not in old]
        if missing:
            raise SwitchError(f"the switch does not report: {', '.join(missing)}")
        new = {**old, **{key: value for key, value in changes.items() if value is not None}}
        try:
            network = IPv4Interface(f"{new['ip']}/{new['mask']}").network
        except ValueError:
            raise SwitchError(f"invalid mask: {new['mask']}") from None
        gateway = IPv4Address(new['gateway'])
        if not new['dhcp'] and int(gateway) and gateway not in network:
            raise SwitchError(f"gateway {gateway} is not in the network {network}")
        written = self.change([
            (st.HOSTNAME, to_cstring(new['name'])), (st.DHCP, bytes([new['dhcp']])),
            (st.IP, IPv4Address(new['ip']).packed), (st.MASK, IPv4Address(new['mask']).packed),
            (st.GATEWAY, gateway.packed)])
        if written and any(new[key] != old[key] for key in ('dhcp', 'ip', 'mask')):
            return self.find_again(new)
        return new

    def find_again(self, new):
        """Wait until the switch has moved to its new address"""
        for _ in range(MOVE_ATTEMPTS):
            for tlvs in self.net.discover(self.net.switch_mac, seconds=2).values():
                info = parse_info(tlvs)
                moved = info.get('dhcp') == new['dhcp'] and (new['dhcp'] or info.get('ip') == new['ip'])
                if moved:
                    self.use_unicast_again(tlvs)
                    return info
            time.sleep(1)
        raise ConnectionProblem("the switch did not report its new address; look for it with the command info")

    def use_unicast_again(self, tlvs):
        reason = self.net.use_unicast(tlvs) if self.unicast else None
        if reason:
            self.log(f"note: requests are broadcast from now on: {reason}")

    def set_account(self, username, password):
        old_password = self.credentials[1]
        if self.change([old_password, (st.NEW_USERNAME, to_cstring(username)),
                        (st.NEW_PASSWORD, to_cstring(password))]):
            self.set_credentials(username, password)

    def save(self):
        """The "Save Config" of the vendor utility"""
        try:
            self.command([(st.SAVE, b'')])
        except (SwitchError, ConnectionProblem) as e:
            # this is how the original smrt sent it
            self.log(f"save as authenticated request failed ({e}), trying it as a query")
            header, _ = self.net.exchange(protocol.GET, [(st.SAVE, b'')])
            if header['error_code']:
                raise SwitchError(f"not saved: {explain(header['error_code'])}") from None
        self.written = False

    def reboot(self):
        try:
            self.command([(st.REBOOT, b'\x01')], seconds=3)
        except ConnectionProblem:
            self.log("note: no reply, which is normal if the switch reboots at once")

    def download_config(self):
        return b''.join(value for number, value in self.command([(st.CONFIG_FILE, b'')])
                        if number == st.CONFIG_FILE)

    def backup(self):
        """The configuration file. Single packets get lost over UDP, so it is downloaded
        several times; the longest file that arrives at least twice wins. A lost packet
        shows up as a shorter file or as a reply that never comes, and a short download
        that happens to repeat cannot hide a complete one, which is longer."""
        if self.dry_run:
            self.download_config()
            return b''
        counts = {}
        for _ in range(BACKUP_ROUNDS):
            try:
                data = self.download_config()
            except ConnectionProblem:
                continue
            if data:
                counts[data] = counts.get(data, 0) + 1
        agreed = [data for data, count in counts.items() if count >= 2]
        if agreed:
            return max(agreed, key=len)
        if not counts:
            raise SwitchError("the switch sent no configuration file")
        raise SwitchError("could not download the configuration file reliably, please try again")
