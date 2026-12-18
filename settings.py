"""Numbers, names and value layouts of everything that can be read or written.

Sources: https://github.com/davidlukac/escp-go/blob/main/PROTOCOL.md (layouts, verified
there on a TL-SG108E v6) and https://github.com/rraat/ESCU (names, error codes).
"""
from typing import NamedTuple

# ---- numbers ----

(MODEL, HOSTNAME, MAC, IP, MASK, GATEWAY, FIRMWARE, HARDWARE, DHCP, NUM_PORTS,
 MANAGEMENT_VLAN, LED, AUTO_SAVE, FACTORY, FLASH_TYPE, CAPABILITY) = range(1, 17)
USERNAME, NEW_USERNAME, PASSWORD, NEW_PASSWORD = range(512, 516)
CONFIG_FILE, REBOOT = 768, 773
SAVE, TOKEN = 2304, 2305
PORT = 4096
IGMP, IGMP_GROUPS, IGMP_SUPPRESSION = range(4352, 4355)
LAG = 4608
MTU_VLAN = 8192
PORT_VLAN_MODE, PORT_VLAN, PORT_VLAN_MAX = range(8448, 8451)
VLAN_MODE, VLAN, PVID, VLAN_MAX = range(8704, 8708)
QOS_MODE, QOS_PRIORITY = 12288, 12289
RATE_IN, RATE_OUT = 12544, 12545
STORM = 12800
STATS = 16384
MIRROR = 16640
CABLE = 16896
LOOP = 17152

# names on the command line
NAMES = {
    MODEL: 'type', HOSTNAME: 'hostname', MAC: 'mac', IP: 'ip_addr', MASK: 'ip_mask',
    GATEWAY: 'gateway', FIRMWARE: 'firmware', HARDWARE: 'hardware', DHCP: 'dhcp',
    NUM_PORTS: 'num_ports', MANAGEMENT_VLAN: 'management_vlan', LED: 'led_status',
    AUTO_SAVE: 'auto_save', FACTORY: 'is_factory', FLASH_TYPE: 'flash_type',
    CAPABILITY: 'capability', USERNAME: 'username', NEW_USERNAME: 'new_username',
    PASSWORD: 'password', NEW_PASSWORD: 'new_password', CONFIG_FILE: 'config_file',
    REBOOT: 'reboot', SAVE: 'save', TOKEN: 'get_token_id', PORT: 'ports',
    IGMP: 'igmp_snooping', IGMP_GROUPS: 'igmp_groups', IGMP_SUPPRESSION: 'igmp_suppression',
    LAG: 'trunk', MTU_VLAN: 'mtu_vlan', PORT_VLAN_MODE: 'port_vlan_enabled',
    PORT_VLAN: 'port_vlan', PORT_VLAN_MAX: 'port_vlan_max', VLAN_MODE: 'vlan_enabled',
    VLAN: 'vlan', PVID: 'pvid', VLAN_MAX: 'vlan_max', QOS_MODE: 'qos1', QOS_PRIORITY: 'qos2',
    RATE_IN: 'bandwidth_in', RATE_OUT: 'bandwidth_out', STORM: 'storm', STATS: 'stats',
    MIRROR: 'mirror', CABLE: 'cable_test', LOOP: 'loop_prev',
}
NUMBERS = {name: number for number, name in NAMES.items()}

# never shown, not even in debug output
SECRETS = {USERNAME, NEW_USERNAME, PASSWORD, NEW_PASSWORD, CONFIG_FILE}

# ---- layouts ----


class Layout(NamedTuple):
    size: int            # bytes per row
    keyed: bool = False  # several rows; the first byte tells which port or group


LAYOUT = {
    PORT: Layout(7, keyed=True),
    IGMP: Layout(1),
    IGMP_SUPPRESSION: Layout(1),
    LAG: Layout(5, keyed=True),
    MTU_VLAN: Layout(2),
    PORT_VLAN_MODE: Layout(1),
    PORT_VLAN: Layout(5, keyed=True),
    VLAN_MODE: Layout(1),
    PVID: Layout(3, keyed=True),
    QOS_MODE: Layout(1),
    QOS_PRIORITY: Layout(2, keyed=True),
    RATE_IN: Layout(6, keyed=True),
    RATE_OUT: Layout(6, keyed=True),
    STORM: Layout(9, keyed=True),
    STATS: Layout(19, keyed=True),
    MIRROR: Layout(10),
    LOOP: Layout(1),
}
VLAN_HEAD = 10  # VLAN rows have no fixed size: id, members, tagged ports, then the name

# settings that a TL-SG108E v1 does not have
OPTIONAL = {IGMP_SUPPRESSION}

# ---- values ----

SPEEDS = {'auto': 1, '10half': 2, '10full': 3, '100half': 4, '100full': 5, '1000full': 6}
SPEED_NAMES = {0: 'down', **{number: name for name, number in SPEEDS.items()}}
QOS_MODES = {'port': 0, '8021p': 1, 'dscp': 2}
STORM_TYPES = ('unicast', 'multicast', 'broadcast')  # in the order of the flags
CABLE_STATES = {0: 'no cable', 1: 'normal', 2: 'open', 3: 'short', 4: 'open+short',
                5: 'cross cable', 255: 'not tested'}
MAX_RATE = 1000000  # kbit/s
RATE_STEP = 64

ERRORS = {
    1: 'request not supported',
    3: 'incomplete request',
    4: 'ports not allowed for this group',
    5: 'wrong user name or password',
    6: 'invalid IP address',
    7: 'wrong user name or password',
    8: 'invalid token',
    9: 'invalid mask',
    10: 'invalid gateway',
    7205: 'port is the mirror destination',
    7206: 'port is mirrored',
    7401: 'port is in another port based VLAN',
    7402: 'port is used for mirroring',
    7403: 'port has a bandwidth limit',
    7404: 'port has storm control',
    7405: 'ports have different QoS priorities',
    7406: 'ports have different speeds',
    7407: 'half duplex is not possible in a LAG',
    7410: 'auto and fixed speed mixed',
    7412: 'a LAG needs at least two ports',
    7413: 'a LAG has at most four ports',
    7414: 'port is in another LAG',
    7415: 'a LAG needs at least two ports',
    7417: 'ports have different flow control',
    7418: 'enabled and disabled ports mixed',
    7419: 'not possible in VLAN mode mtu',
    7503: 'wrong credentials, VLAN does not exist or value refused',
    7505: 'VLAN table is full',
    7900: 'speed and flow control do not fit',
    7901: 'speed not possible in a LAG',
}

# ---- scan ----

# Blocks of 256 numbers that do something instead of reporting a value: login (2), files and
# reboot (3), factory reset (5), firmware (6), save (9). Even a read request may trigger
# them, so they are never queried. The token is the exception; every login asks for it.
ACTION_BLOCKS = {2, 3, 5, 6, 9}

# numbers known from other models, and their neighbours
SCAN_QUICK = [
    *range(1, 17), 4096, *range(4352, 4357), 4608, 4609, 8192, 8193, *range(8448, 8452),
    *range(8704, 8714), 12288, 12289, 12290, 12544, 12545, 12546, 12800, 12801, 13056, 13312,
    13568, 13824, 14080, 14336, 14592, 14848, 15104, 16384, 16385, 16640, 16641, 17152, 17153,
    17408, 17664]
# the first 16 numbers of every block up to the last known one
SCAN_ALL = [*range(1, 16), *(block * 256 + n for block in range(0x10, 0x48) for n in range(16))]


def is_readable(number):
    return 0 < number < 0xffff and (number >> 8 not in ACTION_BLOCKS or number == TOKEN)
