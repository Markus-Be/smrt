"""A simulated switch: keeps settings, checks token and login. Not a real firmware"""
import struct

import protocol
import settings as st

PORTS = range(1, 9)


def off_rows(number):
    return {port: bytes([port]) + bytes(st.LAYOUT[number].size - 1) for port in PORTS}


class FakeSwitch:
    MAC = '02:02:02:02:02:02'

    def __init__(self):
        self.login = [(st.USERNAME, b'admin\0'), (st.PASSWORD, b'admin\0')]
        self.token = 77
        self.system = {
            st.MODEL: b'TL-SG108E\0', st.HOSTNAME: b'TL-SG108E\0', st.MAC: bytes.fromhex('02' * 6),
            st.FIRMWARE: b'1.1.2 Build 20141017\0', st.HARDWARE: b'TL-SG108E 1.0\0', st.DHCP: b'\0',
            st.IP: bytes([192, 168, 0, 1]), st.MASK: bytes([255, 255, 255, 0]),
            st.GATEWAY: bytes([192, 168, 0, 254])}
        self.rows = {
            st.PORT: {port: bytes([port, 1, 0, 1, 6 if port == 1 else 0, 0, 0]) for port in PORTS},
            st.LAG: {group: bytes([group, 0, 0, 0, 0]) for group in (1, 2)},
            st.IGMP: {0: b'\0'}, st.IGMP_GROUPS: {}, st.IGMP_SUPPRESSION: {0: b'\0'},
            st.LOOP: {0: b'\0'}, st.MIRROR: {0: bytes(10)},
            st.MTU_VLAN: {0: b'\0\1'}, st.PORT_VLAN_MODE: {0: b'\1'}, st.VLAN_MODE: {0: b'\0'},
            st.PORT_VLAN: {1: b'\1\0\0\0\xff'}, st.VLAN: {},
            st.PVID: {port: bytes([port, 0, 1]) for port in PORTS},
            st.QOS_MODE: {0: b'\0'}, st.QOS_PRIORITY: off_rows(st.QOS_PRIORITY),
            st.RATE_IN: off_rows(st.RATE_IN), st.RATE_OUT: off_rows(st.RATE_OUT), st.STORM: off_rows(st.STORM),
            st.STATS: {port: struct.pack('!BBBIIII', port, 1, 6, 10, 0, 4000000000, 0) for port in PORTS}}
        self.config_file = [b'\x23\x89' * 700, b'\1' * 100]
        self.previous = None     # number of the request before
        # what happened
        self.actions = []   # (number, value) of commands that are not settings
        self.writes = []    # (number, value) of everything that was written
        self.asked = []     # numbers of all read requests
        # misbehaviour
        self.silent = set()      # numbers that are never answered
        self.lose_once = set()   # numbers whose first answer gets lost
        self.refuse = {}         # number: error code
        self.forget = set()      # numbers that are accepted, but not kept

    def handle(self, packet):
        """Encoded request -> list of encoded replies"""
        header, tlvs = protocol.decode(packet)
        own = header['switch_mac'] == self.system[st.MAC]
        if header['op_code'] != protocol.DISCOVERY and not own:
            return []
        numbers = {number for number, _ in tlvs}
        if numbers & self.silent:
            return []
        if numbers & self.lose_once:
            self.lose_once -= numbers
            return []
        error, parts = {protocol.DISCOVERY: self.discover, protocol.GET: self.read,
                        protocol.SET: self.write}[header['op_code']](header, tlvs)
        self.token += 1
        self.previous = tlvs[0][0] if tlvs else None
        return [protocol.encode(
            dict(header, switch_mac=self.system[st.MAC], op_code=protocol.REPLY_TO[header['op_code']],
                 error_code=error, token_id=self.token, fragment_offset=int(part is not parts[-1])), part)
            for part in parts]

    def discover(self, _header, _tlvs):
        return 0, [list(self.system.items())]

    def read(self, _header, tlvs):
        (number, _), = tlvs
        self.asked.append(number)
        if number in self.refuse:
            return self.refuse[number], [[]]
        if number in self.rows:
            return 0, [[(number, value) for value in self.rows[number].values()]]
        return (0 if number in (st.TOKEN, st.SAVE) else 1), [[]]

    def write(self, header, tlvs):
        if self.previous != st.TOKEN or header['token_id'] != self.token or tlvs[:2] != self.login:
            return 7503, [[]]
        changes = tlvs[2:]
        for number, _ in changes:
            if number in self.refuse:
                return self.refuse[number], [[]]
        if changes == [(st.CONFIG_FILE, b'')]:
            return 0, [[(st.CONFIG_FILE, part)] for part in self.config_file]
        if changes and changes[0][0] == st.CABLE:
            return 0, [[(st.CABLE, value) for value in self.cable(changes[0][1])]]
        for number, value in changes:
            self.writes.append((number, value))
            if number not in self.forget:
                self.apply(number, value)
        return 0, [[]]

    def cable(self, request):
        return [request[:1] + b'\2\0\0\0\x0c'] if request[1:] == b'\1\0\0\0\0' else []

    def apply(self, number, value):
        if number in self.system:
            self.system[number] = value
        elif number == st.NEW_USERNAME:
            self.login[0] = (st.USERNAME, value)
        elif number == st.NEW_PASSWORD:
            self.login[1] = (st.PASSWORD, value)
        elif number in (st.SAVE, st.REBOOT):
            self.actions.append((number, value))
        elif number in (st.VLAN_MODE, st.PORT_VLAN_MODE, st.MTU_VLAN):
            self.change_mode(number, value)
        elif number == st.VLAN:
            self.change_vlan(value)
        elif number == st.PORT:
            # LAG, link and actual flow control are reported, not set
            port, state, _, speed, _, flow, _ = value
            self.rows[number][port] = bytes([port, state, 2, speed, 6, flow, flow])
        elif number in (st.RATE_IN, st.RATE_OUT, st.STORM):
            self.rows[number][value[0]] = value[:1] + b'\0' + value[2:]  # byte 1 is only for writing
        elif number in st.LAYOUT:
            self.rows[number][value[0] if st.LAYOUT[number].keyed else 0] = value

    def change_mode(self, number, value):
        """The three modes exclude each other, and a new one starts with default VLANs"""
        if value[0]:
            self.rows[st.VLAN_MODE][0] = self.rows[st.PORT_VLAN_MODE][0] = b'\0'
            self.rows[st.MTU_VLAN][0] = b'\0\1'
            self.rows[number][0] = value
        else:
            self.rows[number][0] = b'\0' + self.rows[number][0][1:]
        everything = struct.pack('!HII', 1, 255, 0) + b'Default\0'
        self.rows[st.VLAN] = {1: everything} if self.rows[st.VLAN_MODE][0] == b'\1' else {}
        self.rows[st.PORT_VLAN] = {1: b'\1\0\0\0\xff'} if self.rows[st.PORT_VLAN_MODE][0] == b'\1' else {}

    def change_vlan(self, value):
        if self.rows[st.VLAN_MODE][0] != b'\1':
            return  # accepted, but not kept
        vlan, members = struct.unpack('!HI', value[:6])
        self.rows[st.VLAN].pop(vlan, None)
        if members:
            self.rows[st.VLAN][vlan] = value
