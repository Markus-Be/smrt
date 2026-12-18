"""Setting values as text. Unknown or unexpected values stay hexadecimal"""
import struct
from ipaddress import IPv4Address

import settings as st
from binary import from_cstring, mac_to_str, mask_to_ports

LABELS = {
    st.MODEL: 'Model', st.HOSTNAME: 'Name', st.MAC: 'MAC address', st.IP: 'IP address',
    st.MASK: 'Network mask', st.GATEWAY: 'Gateway', st.FIRMWARE: 'Firmware',
    st.HARDWARE: 'Hardware', st.DHCP: 'DHCP', st.NUM_PORTS: 'Number of ports',
    st.MANAGEMENT_VLAN: 'Management VLAN', st.LED: 'LEDs', st.AUTO_SAVE: 'Save automatically',
    st.FACTORY: 'Factory settings', st.FLASH_TYPE: 'Flash type', st.CAPABILITY: 'Capability',
    st.PORT: 'Ports', st.IGMP: 'IGMP snooping', st.IGMP_GROUPS: 'IGMP groups',
    st.IGMP_SUPPRESSION: 'IGMP report suppression', st.LAG: 'LAGs', st.MTU_VLAN: 'MTU VLAN',
    st.PORT_VLAN_MODE: 'Port based VLAN', st.PORT_VLAN: 'Port based VLANs',
    st.PORT_VLAN_MAX: 'Port based VLANs, maximum', st.VLAN_MODE: '802.1Q VLAN',
    st.VLAN: '802.1Q VLANs', st.PVID: 'PVID (VLAN of untagged packets)',
    st.VLAN_MAX: '802.1Q VLANs, maximum', st.QOS_MODE: 'QoS mode',
    st.QOS_PRIORITY: 'QoS priority', st.RATE_IN: 'Ingress limit', st.RATE_OUT: 'Egress limit',
    st.STORM: 'Storm control', st.STATS: 'Packet counters', st.MIRROR: 'Port mirroring',
    st.CABLE: 'Cable test', st.LOOP: 'Loop prevention',
}
PRIORITIES = {0: '1 (lowest)', 1: '2', 2: '3', 3: '4 (highest)'}
QOS_MODES = {0: 'by port', 1: 'by 802.1p tag', 2: 'by DSCP and 802.1p tag'}

# ---- formatters: the text of one row; an exception means that the value does not fit ----


def ranges(ports):
    """[1, 2, 3, 5] -> '1-3,5'"""
    parts = []
    for port in sorted(set(ports)):
        if parts and parts[-1][1] == port - 1:
            parts[-1][1] = port
        else:
            parts.append([port, port])
    return ','.join(str(a) if a == b else f'{a}-{b}' for a, b in parts) or 'none'


def mask_text(mask):
    return ranges(mask_to_ports(mask))


def number_text(value):
    return str(int.from_bytes(value, 'big'))


def address_text(value):
    return str(IPv4Address(value))


def switch_text(value):
    state, = value
    return {0: 'off', 1: 'on'}[state]


def rate_text(rate):
    return f'{rate} kbit/s' if rate else 'unlimited'


def port_text(value):
    _, state, lag, speed, link, flow, _ = value
    group = f', LAG {lag}' if lag else ''
    return (f'{switch_text([state])}, speed {st.SPEED_NAMES[speed]}, link {st.SPEED_NAMES[link]}, '
            f'flow control {switch_text([flow])}{group}')


def stats_text(value):
    *_, sent, sent_bad, received, received_bad = struct.unpack('!BBBIIII', value)
    if not any((sent, sent_bad, received, received_bad)):
        return 'nothing sent or received'
    share = f' ({100 * received_bad / (received + received_bad):.1f} %)' if received_bad else ''
    return f'sent {sent} good, {sent_bad} bad; received {received} good, {received_bad} bad{share}'


def pvid_text(value):
    return f"VLAN {struct.unpack('!BH', value)[1]}"


def priority_text(value):
    _, priority = value
    return PRIORITIES[priority]


def limit_text(value):
    return rate_text(struct.unpack('!BBI', value)[2])


def storm_text(value):
    _, _, *flags, rate = struct.unpack('!BBBBBI', value)
    types = [name for name, flag in zip(st.STORM_TYPES, flags) if flag]
    return f"{', '.join(types)} limited to {rate_text(rate)}" if types and rate else 'off'


def lag_text(value):
    group, members = struct.unpack('!BI', value)
    return f'LAG {group}: ports {mask_text(members)}'


def port_vlan_text(value):
    vlan, members = struct.unpack('!BI', value)
    return f'VLAN {vlan}: ports {mask_text(members)}'


def vlan_text(value):
    vlan, members, tagged = struct.unpack('!HII', value[:st.VLAN_HEAD])
    name = from_cstring(value[st.VLAN_HEAD:])
    return f'VLAN {vlan} "{name}": untagged {mask_text(members & ~tagged)}, tagged {mask_text(tagged)}'


def mtu_vlan_text(value):
    state, uplink = value
    return f'on, uplink port {uplink}' if state else 'off'


def qos_mode_text(value):
    mode, = value
    return QOS_MODES[mode]


def mirror_text(value):
    state, target, ingress, egress = struct.unpack('!BBII', value)
    if not state:
        return 'off'
    return f'to port {target}: ingress of {mask_text(ingress)}, egress of {mask_text(egress)}'


def igmp_text(value):
    return '; '.join(f'{address_text(ip)} in VLAN {vlan}: ports {mask_text(ports)}'
                     for ip, vlan, ports in struct.iter_unpack('!4sHI', value))


def cable_text(value):
    _, state, *length = value
    return f"{st.CABLE_STATES[state]}, {number_text(bytes(length))} m"


FORMATTERS = {
    st.MODEL: from_cstring, st.HOSTNAME: from_cstring, st.FIRMWARE: from_cstring,
    st.HARDWARE: from_cstring, st.MAC: mac_to_str, st.IP: address_text, st.MASK: address_text,
    st.GATEWAY: address_text, st.DHCP: switch_text, st.NUM_PORTS: number_text,
    st.LED: switch_text, st.AUTO_SAVE: switch_text, st.FACTORY: switch_text,
    st.PORT: port_text, st.IGMP: switch_text, st.IGMP_GROUPS: igmp_text,
    st.IGMP_SUPPRESSION: switch_text, st.LAG: lag_text, st.MTU_VLAN: mtu_vlan_text,
    st.PORT_VLAN_MODE: switch_text, st.PORT_VLAN: port_vlan_text, st.PORT_VLAN_MAX: number_text,
    st.VLAN_MODE: switch_text, st.VLAN: vlan_text, st.PVID: pvid_text, st.VLAN_MAX: number_text,
    st.QOS_MODE: qos_mode_text, st.QOS_PRIORITY: priority_text, st.RATE_IN: limit_text,
    st.RATE_OUT: limit_text, st.STORM: storm_text, st.STATS: stats_text, st.MIRROR: mirror_text,
    st.CABLE: cable_text, st.LOOP: switch_text,
}
PER_PORT = {st.PORT, st.PVID, st.QOS_PRIORITY, st.RATE_IN, st.RATE_OUT, st.STORM, st.STATS, st.CABLE}

# ---- settings ----


def format_value(number, value):
    """Text of one value, None if it cannot be read"""
    try:
        return FORMATTERS[number](value)
    except (KeyError, ValueError, struct.error):
        return None


def plain(number, value):
    if number in st.SECRETS:
        return '(hidden)'
    text = format_value(number, value)
    return 'raw ' + value.hex(':') if text is None else text


def lines(number, values):
    """Text lines of one setting; ports with the same value share a line"""
    rows, ports = [], {}
    for value in filter(None, values):
        text = plain(number, value)
        if number in PER_PORT and not text.startswith('raw '):
            ports.setdefault(text, []).append(value[0])
        else:
            rows.append(text)
    rows += [f'port {ranges(members)}: {text}' for text, members in ports.items()]
    label = f"{LABELS.get(number, st.NAMES.get(number, '*** unknown ***'))} [{number}]:"
    if not rows:
        return [label + ' no entries']
    if len(rows) == 1:
        return [f'{label} {rows[0]}']
    return [label, *('    ' + row for row in rows)]


def reply_lines(tlvs, shown=()):
    """Text lines of all settings in a reply, except for the numbers in `shown`"""
    grouped = {}
    for number, value in tlvs:
        if number not in shown:
            grouped.setdefault(number, []).append(value)
    return [line for number, values in grouped.items() for line in lines(number, values)]
