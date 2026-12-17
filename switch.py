"""Typed reads and writes for the settings of an Easy Smart switch.

Value layouts: https://github.com/davidlukac/escp-go/blob/main/PROTOCOL.md
(verified there on a TL-SG108E v6). Older hardware may differ, so every write
    1. reads the setting first and refuses if its rows do not have the known size,
    2. checks the error code of the reply,
    3. reads the setting again and compares it.
"""
import struct
import time
from ipaddress import IPv4Address

from binary import byte2ports, mac_to_str
from network import ConnectionProblem
from protocol import Protocol

NAME, MAC, IP, MASK, GATEWAY, DHCP, NUM_PORTS, AUTO_SAVE = 2, 3, 4, 5, 6, 9, 10, 13
USERNAME, NEW_USERNAME, PASSWORD, NEW_PASSWORD = 512, 513, 514, 515
CONFIG_FILE, REBOOT, SAVE, TOKEN = 768, 773, 2304, 2305
PORT, IGMP, IGMP_GROUPS, IGMP_SUPPRESSION, LAG = 4096, 4352, 4353, 4354, 4608
MTU_VLAN, PORT_VLAN_MODE, PORT_VLAN = 8192, 8448, 8449
VLAN_MODE, VLAN, PVID = 8704, 8705, 8706
QOS_MODE, QOS_PRIORITY, RATE_IN, RATE_OUT, STORM = 12288, 12289, 12544, 12545, 12800
STATS, MIRROR, CABLE, LOOP = 16384, 16640, 16896, 17152

# type: (bytes per row, length of the key at the start of a row)
LAYOUT = {
    PORT: (7, 1), IGMP: (1, 0), IGMP_SUPPRESSION: (1, 0), LAG: (5, 1),
    MTU_VLAN: (2, 0), PORT_VLAN_MODE: (1, 0), PORT_VLAN: (5, 1),
    VLAN_MODE: (1, 0), PVID: (3, 1), QOS_MODE: (1, 0), QOS_PRIORITY: (2, 1),
    RATE_IN: (6, 1), RATE_OUT: (6, 1), STORM: (9, 1),
    STATS: (19, 1), MIRROR: (10, 0), LOOP: (1, 0),
}
OPTIONAL = {IGMP_SUPPRESSION}  # not answered by a TL-SG108E v1
VLAN_HEAD = 10  # id, members, tagged; then the name

SPEEDS = {'auto': 1, '10half': 2, '10full': 3, '100half': 4, '100full': 5, '1000full': 6}
SPEED_NAMES = {0: 'down', **{v: k for k, v in SPEEDS.items()}}
QOS_MODES = {'port': 0, '8021p': 1, 'dscp': 2}
# from the web page of newer models
# Blocks of numbers that do something instead of reporting a value: login (2), files and
# reboot (3), factory reset (5), firmware (6), save (9). Even a read request may trigger
# them, so they are never queried.
ACTION_BLOCKS = {2, 3, 5, 6, 9}
# numbers that other models or the vendor utility use, in blocks that only hold settings
SCAN_QUICK = [*range(1, 17), 4096, *range(4352, 4357), 4608, 4609, 8192, 8193, *range(8448, 8452),
              *range(8704, 8714), 12288, 12289, 12290, 12544, 12545, 12546, 12800, 12801,
              13056, 13312, 13568, 13824, 14080, 14336, 14592, 14848, 15104,
              16384, 16385, 16640, 16641, 17152, 17153, 17408, 17664]
SCAN_ALL = [b * 256 + n for b in [0, *range(0x10, 0x48)] for n in range(16) if b or n]
CABLE_STATES = {0: 'no cable', 1: 'normal', 2: 'open', 3: 'short', 4: 'open+short', 5: 'cross cable',
                255: 'not tested'}
STORM_TYPES = ('unicast', 'multicast', 'broadcast')  # order of the flags on the wire
MAX_RATE = 1000000

ERRORS = {
    1: 'request not supported', 3: 'incomplete request', 4: 'ports not allowed for this group',
    5: 'wrong user name or password', 6: 'invalid IP address', 7: 'wrong user name or password',
    8: 'invalid token', 9: 'invalid mask', 10: 'invalid gateway',
    7205: 'port is the mirror destination', 7206: 'port is mirrored',
    7401: 'port is in another port based VLAN', 7403: 'port has a bandwidth limit',
    7404: 'port has storm control', 7405: 'ports have different QoS priorities',
    7406: 'ports have different speeds', 7407: 'half duplex is not possible in a LAG',
    7402: 'port is used for mirroring', 7412: 'a LAG needs at least two ports',
    7413: 'a LAG has at most four ports', 7414: 'port is in another LAG',
    7419: 'not possible in VLAN mode mtu',
    7410: 'auto and fixed speed mixed', 7415: 'a LAG needs at least two ports',
    7417: 'ports have different flow control', 7418: 'enabled and disabled ports mixed',
    7503: 'wrong credentials, VLAN does not exist or value refused', 7505: 'VLAN table is full',
    7900: 'speed and flow control do not fit', 7901: 'speed not possible in a LAG',
}


class SwitchError(Exception):
    pass


def mask(ports):
    return sum(1 << (p - 1) for p in set(ports))


def unmask(value):
    return [int(p) for p in byte2ports(value).split(',') if p]


def cstr(text):
    return text.encode('ascii') + b'\x00'


def text(value):
    return value.split(b'\x00', 1)[0].decode('ascii', 'replace')


class Switch:
    def __init__(self, net, username, password, dry_run=False, log=print):
        self.net, self.username, self.password = net, username, password
        self.dry_run, self.log = dry_run, log
        self.unicast = net.switch_ip is not None
        self.written = False
        self._num_ports = None

    # ---- transport ----

    def get(self, dtype):
        """Values of one type. Only reads are repeated when a packet gets lost"""
        for attempt in range(3):
            try:
                header, tlvs = self.net.exchange(Protocol.GET, [(dtype, b'')], seconds=3)
                break
            except ConnectionProblem:
                if attempt == 2:
                    raise ConnectionProblem("no reply to a read of setting %d" % dtype)
        if header['error_code']:
            raise SwitchError("switch refused to read setting %d: %s"
                              % (dtype, self.explain(header['error_code'])))
        return [v for t, v in tlvs if t == dtype and v]

    def scan(self, numbers, passes, progress=lambda text: None):
        """Read requests only. Yields (number, error code, [(type, value)]) of every answer.

        Single packets do get lost, so silent numbers are asked again in later passes.
        """
        numbers = list(numbers)
        for number in numbers:
            if number >> 8 in ACTION_BLOCKS:
                raise SwitchError("number %d is not a setting" % number)
        for turn in range(passes):
            silent = []
            for count, number in enumerate(numbers):
                progress("pass %d of %d: %d of %d" % (turn + 1, passes, count + 1, len(numbers)))
                try:
                    header, tlvs = self.net.exchange(Protocol.GET, [(number, b'')], seconds=0.5)
                    yield number, header['error_code'], tlvs
                except ConnectionProblem:
                    silent.append(number)
                    # silence is normal for an unknown number; make sure that it is only that
                    if len(silent) % 16 == 0:
                        self.get(PORT)
            numbers = silent

    def explain(self, code):
        return "error %d (%s)" % (code, ERRORS.get(code, 'unknown'))

    def credentials(self):
        return [(USERNAME, cstr(self.username)), (PASSWORD, cstr(self.password))]

    def command(self, tlvs, seconds=10):
        """One authenticated request; never repeated"""
        if self.dry_run:
            for dtype, value in tlvs:
                shown = '(hidden)' if dtype in (USERNAME, NEW_USERNAME, PASSWORD, NEW_PASSWORD) \
                    else value.hex(':') or '(empty)'
                self.log("dry run, would send: type %d value %s" % (dtype, shown))
            return None, []
        self.net.exchange(Protocol.GET, [(TOKEN, b'')])
        try:
            header, reply = self.net.exchange(Protocol.LOGIN, self.credentials() + tlvs, seconds)
        except ConnectionProblem:
            raise ConnectionProblem("no reply to the request; it may have been carried out or not")
        if header['error_code']:
            raise SwitchError("switch refused the request: " + self.explain(header['error_code']))
        return header, reply

    def login(self):
        self.net.exchange(Protocol.GET, [(TOKEN, b'')])
        header, _ = self.net.exchange(Protocol.LOGIN, self.credentials())
        return header['error_code']

    def rows(self, dtype):
        """All rows of a setting, {key: value} (key 0 for settings with one row)"""
        size, key = LAYOUT[dtype]
        found = {}
        for value in self.get(dtype):
            if len(value) != size:
                raise SwitchError("setting %d has %d bytes per row on this switch, expected %d (%s); "
                                  "nothing was changed" % (dtype, len(value), size, value.hex(':')))
            found[value[0] if key else 0] = value
        return found

    def one(self, dtype):
        rows = self.rows(dtype)
        if 0 not in rows:
            raise SwitchError("the switch did not report setting %d" % dtype)
        return rows[0]

    def put(self, dtype, values, ignore=(), known=None):
        """Write rows one by one, then compare. `ignore`: bytes the switch sets itself"""
        before = self.rows(dtype) if known is None else known
        if not before:
            raise SwitchError("the switch does not report setting %d, so it is not written" % dtype)
        for value in values:
            assert len(value) == LAYOUT[dtype][0]
            self.command([(dtype, value)])
        if self.dry_run:
            return
        self.written = True
        after, keyed = self.rows(dtype), LAYOUT[dtype][1]

        def strip(v):
            return bytes(b for i, b in enumerate(v) if i not in ignore)
        for value in values:
            key = value[0] if keyed else 0
            got = after.get(key)
            if got is None and not any(value[keyed:]):
                continue  # a removed group may vanish from the list
            if got is None or strip(got) != strip(value):
                raise SwitchError("the switch accepted the request, but reports %s instead of %s"
                                  % (got.hex(':') if got else 'nothing', value.hex(':')))

    # ---- helpers ----

    @property
    def num_ports(self):
        if self._num_ports is None:
            self._num_ports = len(self.rows(PORT))
        return self._num_ports

    def check_ports(self, ports):
        bad = [p for p in ports if not 1 <= p <= self.num_ports]
        if bad or not ports:
            raise SwitchError("invalid port(s) %s, this switch has 1-%d" % (bad or '(none)', self.num_ports))
        return sorted(set(ports))

    # ---- system ----

    def info(self):
        _, tlvs = self.net.exchange(Protocol.DISCOVERY, [])
        return self.parse_info(tlvs)

    @staticmethod
    def parse_info(tlvs):
        raw = dict(tlvs)
        out = {}
        for dtype, label in ((1, 'model'), (NAME, 'name'), (7, 'firmware'), (8, 'hardware')):
            if dtype in raw:
                out[label] = text(raw[dtype])
        if MAC in raw:
            out['mac'] = mac_to_str(raw[MAC])
        for dtype, label in ((IP, 'ip'), (MASK, 'mask'), (GATEWAY, 'gateway')):
            if len(raw.get(dtype, b'')) == 4:
                out[label] = str(IPv4Address(raw[dtype]))
        for dtype, label in ((DHCP, 'dhcp'), (AUTO_SAVE, 'auto_save')):
            if raw.get(dtype):
                out[label] = raw[dtype][0] != 0
        return out

    def set_system(self, **changes):
        """Name and address settings are always written as a group"""
        info = self.info()
        missing = [k for k in ('name', 'dhcp', 'ip', 'mask', 'gateway') if k not in info]
        if missing:
            raise SwitchError("the switch does not report: " + ', '.join(missing))
        new = dict(info, **{k: v for k, v in changes.items() if v is not None})
        if not new['dhcp']:
            network = int(IPv4Address(new['ip'])) & int(IPv4Address(new['mask']))
            if int(IPv4Address(new['gateway'])) and \
                    int(IPv4Address(new['gateway'])) & int(IPv4Address(new['mask'])) != network:
                raise SwitchError("gateway %(gateway)s is not in the network of %(ip)s/%(mask)s" % new)
        self.command([
            (NAME, cstr(new['name'])), (DHCP, bytes([new['dhcp']])),
            (IP, IPv4Address(new['ip']).packed), (MASK, IPv4Address(new['mask']).packed),
            (GATEWAY, IPv4Address(new['gateway']).packed)])
        self.written = not self.dry_run
        if self.written and any(new[k] != info[k] for k in ('dhcp', 'ip', 'mask')):
            new = self.find_again(new)
        return new

    def find_again(self, new):
        """Wait until the switch has moved to its new address"""
        mac = mac_to_str(self.net.header['switch_mac'])
        for _ in range(8):
            for tlvs in self.net.discover(mac, seconds=2).values():
                info = self.parse_info(tlvs)
                if info.get('dhcp') != new['dhcp'] or not new['dhcp'] and info.get('ip') != new['ip']:
                    continue
                if self.unicast:
                    reason = self.net.use_unicast(tlvs)
                    if reason:
                        self.log("note: requests are broadcast from now on: " + reason)
                return info
            time.sleep(1)
        raise ConnectionProblem("the switch did not report the new address within 8 tries; look for it with the command info")

    def set_password(self, username, password):
        self.command([(PASSWORD, cstr(self.password)), (NEW_USERNAME, cstr(username)),
                      (NEW_PASSWORD, cstr(password))])
        if not self.dry_run:
            self.username, self.password, self.written = username, password, True

    def save(self):
        """The utility's "Save Config". The layout is not documented for old hardware"""
        try:
            self.command([(SAVE, b'')])
        except (SwitchError, ConnectionProblem) as e:
            # this is how the original smrt sent it
            self.log("save as authenticated request failed (%s), trying it as a query" % e)
            header, _ = self.net.exchange(Protocol.GET, [(SAVE, b'')])
            if header['error_code']:
                raise SwitchError("not saved: " + self.explain(header['error_code']))

    def reboot(self):
        try:
            self.command([(REBOOT, b'\x01')], seconds=3)
        except ConnectionProblem:
            pass  # it may be gone before it answers

    def backup(self):
        def download():
            return b''.join(v for t, v in self.command([(CONFIG_FILE, b'')])[1] if t == CONFIG_FILE)
        first = download()
        if not first:
            raise SwitchError("the switch sent no configuration file")
        if download() != first:
            raise SwitchError("two downloads differ, please try again")
        return first

    # ---- switching ----

    def ports(self):
        return [dict(port=v[0], enabled=v[1] == 1, lag=v[2], speed=SPEED_NAMES.get(v[3], v[3]),
                     link=SPEED_NAMES.get(v[4], v[4]), flow=v[5] == 1, flow_actual=v[6] == 1)
                for _, v in sorted(self.rows(PORT).items())]

    def set_port(self, ports, enabled=None, speed=None, flow=None):
        before = self.rows(PORT)
        values = []
        for p in self.check_ports(ports):
            old = before[p]
            state = old[1] if enabled is None else int(enabled)
            cfg = old[3] if speed is None else SPEEDS[speed]
            fc = old[5] if flow is None else int(flow)
            if fc and cfg not in (SPEEDS['auto'], SPEEDS['1000full']):
                raise SwitchError("port %d: flow control needs speed auto or 1000full (add --flow off)" % p)
            values.append(bytes([p, state, 0, cfg, 0, fc, 0]))
        self.put(PORT, values, ignore=(2, 4, 6), known=before)

    def lags(self):
        return {k: unmask(int.from_bytes(v[1:], 'big')) for k, v in sorted(self.rows(LAG).items())}

    def set_lag(self, group, ports):
        if ports:
            self.check_ports(ports)
            if not 2 <= len(set(ports)) <= 4:
                raise SwitchError("a LAG needs two to four ports")
        before = self.rows(LAG)
        if before and group not in before:
            raise SwitchError("this switch has the LAGs " + ', '.join(map(str, sorted(before))))
        self.put(LAG, [struct.pack('!BI', group, mask(ports))], known=before)

    def igmp(self):
        on, rows = self.one(IGMP)[0] == 1, []
        if on:
            try:
                rows = self.get(IGMP_GROUPS)
            except ConnectionProblem:
                self.log("note: the switch does not answer the request for the group list")
        groups = [(str(IPv4Address(v[i:i+4])), int.from_bytes(v[i+4:i+6], 'big'),
                   unmask(int.from_bytes(v[i+6:i+10], 'big')))
                  for v in rows for i in range(0, len(v) - 9, 10)]
        return on, groups

    def set_igmp(self, enabled):
        self.put(IGMP, [bytes([enabled])])

    def set_igmp_suppression(self, enabled):
        self.put(IGMP_SUPPRESSION, [bytes([enabled])])

    # ---- monitoring ----

    def stats(self):
        return [(v[0], v[1] == 1, SPEED_NAMES.get(v[2], v[2])) + struct.unpack('!IIII', v[3:])
                for _, v in sorted(self.rows(STATS).items())]

    def mirror(self):
        on, dest, ingress, egress = struct.unpack('!BBII', self.one(MIRROR))
        return (dest, unmask(ingress), unmask(egress)) if on else None

    def set_mirror(self, dest, ingress=(), egress=()):
        if dest is None:
            return self.put(MIRROR, [bytes(10)])
        self.check_ports([dest, *ingress, *egress])
        if dest in (*ingress, *egress):
            raise SwitchError("the destination port cannot be mirrored itself")
        if not ingress and not egress:
            raise SwitchError("name the mirrored ports with --ingress and/or --egress")
        self.put(MIRROR, [struct.pack('!BBII', 1, dest, mask(ingress), mask(egress))])

    def cable_test(self, port):
        """Returns (state, metres, raw values); state and metres are None if unreadable.

        Format from https://github.com/philippechataignon/smrt/pull/12:
        authenticated request with port, 1, 0 (4 bytes); answer port, state, length.
        """
        _, tlvs = self.command([(CABLE, struct.pack('!BBI', port, 1, 0))], seconds=15)
        if self.dry_run:
            return None, None, []
        raw = [v for t, v in tlvs if t == CABLE and v]
        for v in raw:
            if len(v) >= 3 and v[0] == port:
                return (CABLE_STATES.get(v[1], 'unknown (%d)' % v[1]),
                        int.from_bytes(v[2:], 'big'), raw)
        return None, None, raw

    def loop_prevention(self):
        return self.one(LOOP)[0] == 1

    def set_loop_prevention(self, enabled):
        self.put(LOOP, [bytes([enabled])])

    # ---- VLAN ----

    def vlan_mode(self):
        if self.one(VLAN_MODE)[0]:
            return '8021q'
        if self.one(PORT_VLAN_MODE)[0]:
            return 'port'
        if self.one(MTU_VLAN)[0]:
            return 'mtu'
        return 'off'

    def set_vlan_mode(self, mode, uplink=None):
        old = self.vlan_mode()
        if mode == 'mtu':
            if uplink is None:
                raise SwitchError("mode mtu needs --uplink PORT")
            self.check_ports([uplink])
            self.put(MTU_VLAN, [bytes([1, uplink])])
        elif mode == old:
            return
        elif mode == '8021q':
            self.put(VLAN_MODE, [b'\x01'])
        elif mode == 'port':
            self.put(PORT_VLAN_MODE, [b'\x01'])
        elif old == '8021q':
            self.put(VLAN_MODE, [b'\x00'])
        elif old == 'port':
            self.put(PORT_VLAN_MODE, [b'\x00'])
        elif old == 'mtu':
            # byte 1 is the uplink port, which the switch resets
            self.put(MTU_VLAN, [b'\x00\x01'], ignore=(1,))
        if not self.dry_run and self.vlan_mode() != mode:
            raise SwitchError("the switch now reports VLAN mode " + self.vlan_mode())

    def need_mode(self, mode):
        # the switch accepts such writes without an error, but forgets them
        if self.vlan_mode() != mode:
            raise SwitchError("this needs VLAN mode %s, current mode is %s (see command vlan-mode)"
                              % (mode, self.vlan_mode()))

    def vlans(self):
        out = {}
        for v in self.get(VLAN):
            if len(v) < VLAN_HEAD:
                raise SwitchError("unexpected VLAN entry " + v.hex(':'))
            vid, members, tagged = struct.unpack('!HII', v[:VLAN_HEAD])
            out[vid] = (unmask(members), unmask(tagged), text(v[VLAN_HEAD:]))
        return out

    def set_vlan(self, vid, members=None, tagged=None, name=None):
        self.need_mode('8021q')
        if not 1 <= vid <= 4094:
            raise SwitchError("VLAN id must be 1-4094")
        old = self.vlans().get(vid, ([], [], ''))
        if members is None:
            members = old[0]
        if tagged is None:
            tagged = [p for p in old[1] if p in members]
        members = self.check_ports([*members, *tagged])
        name = old[2] if name is None else name
        if len(name) > 10 and name != old[2]:
            self.log("note: newer switches allow only 10 characters in a VLAN name")
        self.command([(VLAN, struct.pack('!HII', vid, mask(members), mask(tagged)) + cstr(name))])
        if self.dry_run:
            return
        self.written = True
        if self.vlans().get(vid) != (members, sorted(set(tagged)), name):
            raise SwitchError("the switch accepted the request, but reports %s"
                              % (self.vlans().get(vid),))

    def delete_vlan(self, vid):
        self.need_mode('8021q')
        if vid == 1:
            raise SwitchError("VLAN 1 cannot be deleted")
        if vid not in self.vlans():
            raise SwitchError("there is no VLAN %d" % vid)
        self.command([(VLAN, struct.pack('!HII', vid, 0, 0) + b'\x00')])
        if self.dry_run:
            return
        self.written = True
        if vid in self.vlans():
            raise SwitchError("VLAN %d still exists" % vid)

    def pvids(self):
        return {k: int.from_bytes(v[1:], 'big') for k, v in sorted(self.rows(PVID).items())}

    def set_pvid(self, vid, ports):
        self.need_mode('8021q')
        if vid not in self.vlans() and not self.dry_run:
            raise SwitchError("there is no VLAN %d" % vid)
        self.put(PVID, [struct.pack('!BH', p, vid) for p in self.check_ports(ports)])

    def port_vlans(self):
        return {k: unmask(int.from_bytes(v[1:], 'big')) for k, v in sorted(self.rows(PORT_VLAN).items())}

    def set_port_vlan(self, vid, ports):
        self.need_mode('port')
        if not 2 <= vid <= self.num_ports:
            raise SwitchError("port based VLAN id must be 2-%d" % self.num_ports)
        if ports:
            self.check_ports(ports)
        self.put(PORT_VLAN, [struct.pack('!BI', vid, mask(ports))])

    def mtu_uplink(self):
        return self.one(MTU_VLAN)[1]

    # ---- QoS ----

    def qos(self):
        return (self.one(QOS_MODE)[0],
                {k: v[1] + 1 for k, v in sorted(self.rows(QOS_PRIORITY).items())})

    def set_qos_mode(self, mode):
        self.put(QOS_MODE, [bytes([QOS_MODES[mode]])])

    def set_priority(self, ports, priority):
        ports = self.check_ports(ports)
        if self.qos()[0] != QOS_MODES['port'] and not self.dry_run:
            self.log("note: the QoS mode is not port; the switch may ignore port priorities")
        before = self.rows(QOS_PRIORITY)
        # like the vendor utility: one request with a row for every port
        values = {p: bytes([p, priority - 1 if p in ports else v[1]]) for p, v in before.items()}
        self.command([(QOS_PRIORITY, v) for _, v in sorted(values.items())])
        if self.dry_run:
            return
        self.written = True
        if self.rows(QOS_PRIORITY) != values:
            raise SwitchError("the switch accepted the request, but reports other priorities")

    def rates(self):
        rin, rout = self.rows(RATE_IN), self.rows(RATE_OUT)
        return {p: (int.from_bytes(rin[p][2:], 'big'), int.from_bytes(rout[p][2:], 'big'))
                for p in sorted(rin.keys() & rout.keys())}

    def set_rate(self, ports, ingress=None, egress=None):
        ports = self.check_ports(ports)
        if ingress and any(self.storm()[p][1] for p in ports):
            raise SwitchError("storm control and an ingress limit exclude each other; turn storm control off first")
        if egress and any(p['flow'] for p in self.ports() if p['port'] in ports):
            self.log("note: TP-Link recommends to disable flow control on ports with an egress limit")
        for dtype, rate in ((RATE_IN, ingress), (RATE_OUT, egress)):
            if rate is not None:
                rate = self.round_rate(rate)
                self.put(dtype, [struct.pack('!BBI', p, rate > 0, rate) for p in ports], ignore=(1,))

    def round_rate(self, rate):
        if not 0 <= rate <= MAX_RATE:
            raise SwitchError("rate must be 0-%d kbit/s" % MAX_RATE)
        rounded = max(64, rate // 64 * 64) if rate else 0
        if rounded != rate:
            self.log("note: rate %d is rounded to %d kbit/s (steps of 64)" % (rate, rounded))
        return rounded

    def storm(self):
        out = {}
        for p, v in sorted(self.rows(STORM).items()):
            rate = int.from_bytes(v[5:], 'big')
            out[p] = (rate, [n for n, f in zip(STORM_TYPES, v[2:5]) if f] if rate else [])
        return out

    def set_storm(self, ports, types, rate):
        ports = self.check_ports(ports)
        if types and any(self.rates()[p][0] for p in ports):
            raise SwitchError("storm control and an ingress limit exclude each other; remove the limit first")
        if types and not rate:
            raise SwitchError("storm control needs --rate")
        rate = self.round_rate(rate) if types else 0
        flags = [int(t in types) for t in STORM_TYPES]
        self.put(STORM, [struct.pack('!BBBBBI', p, bool(types), *flags, rate) for p in ports], ignore=(1,))
