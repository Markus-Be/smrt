"""Raw setting values as text. Unknown or unexpected values stay hexadecimal"""
import struct
from ipaddress import IPv4Address

import switch as sw
from binary import mac_to_str

LABELS = {
    1: 'Model', 2: 'Name', 3: 'MAC address', 4: 'IP address', 5: 'Network mask', 6: 'Gateway',
    7: 'Firmware', 8: 'Hardware', 9: 'DHCP', 10: 'Number of ports', 11: 'Management VLAN', 12: 'LEDs',
    13: 'Save automatically', 14: 'Factory settings', 15: 'Flash type', 16: 'Capability',
    sw.PORT: 'Ports', sw.IGMP: 'IGMP snooping', sw.IGMP_GROUPS: 'IGMP groups',
    sw.IGMP_SUPPRESSION: 'IGMP report suppression', sw.LAG: 'LAGs', sw.MTU_VLAN: 'MTU VLAN',
    sw.PORT_VLAN_MODE: 'Port based VLAN', sw.PORT_VLAN: 'Port based VLANs',
    8450: 'Port based VLANs, maximum', sw.VLAN_MODE: '802.1Q VLAN', sw.VLAN: '802.1Q VLANs',
    sw.PVID: 'PVID (VLAN of untagged packets)', 8707: '802.1Q VLANs, maximum',
    sw.QOS_MODE: 'QoS mode', sw.QOS_PRIORITY: 'QoS priority', sw.RATE_IN: 'Ingress limit',
    sw.RATE_OUT: 'Egress limit', sw.STORM: 'Storm control', sw.STATS: 'Packet counters',
    sw.MIRROR: 'Port mirroring', sw.CABLE: 'Cable test', sw.LOOP: 'Loop prevention',
}
TEXT, ADDRESS, NUMBER = {1, 2, 7, 8}, {4, 5, 6}, {10, 8450, 8707}
SWITCHES = {9, 12, 13, 14, sw.IGMP, sw.IGMP_SUPPRESSION, sw.PORT_VLAN_MODE, sw.VLAN_MODE, sw.LOOP}


def ranges(ports):
    """[1, 2, 3, 5] -> '1-3,5'"""
    parts = []
    for p in sorted(set(ports)):
        if parts and parts[-1][1] == p - 1:
            parts[-1][1] = p
        else:
            parts.append([p, p])
    return ','.join(str(a) if a == b else '%d-%d' % (a, b) for a, b in parts) or 'none'


def on_off(value):
    return {0: 'off', 1: 'on'}[value]


def rate(value):
    return '%d kbit/s' % value if value else 'unlimited'


def describe(dtype, v):
    """(port or None, text) of one row; raises an exception if the value does not fit"""
    if dtype in TEXT:
        return None, v.split(b'\x00', 1)[0].decode('ascii')
    if dtype in ADDRESS:
        return None, str(IPv4Address(v))
    if dtype in NUMBER:
        return None, str(int.from_bytes(v, 'big'))
    if dtype in SWITCHES:
        value, = v
        return None, on_off(value)
    if dtype == 3:
        return None, mac_to_str(v)
    if dtype == sw.PORT:
        port, state, lag, speed, link, flow, _ = v
        return port, '%s, speed %s, link %s, flow control %s%s' % (
            on_off(state), sw.SPEED_NAMES[speed], sw.SPEED_NAMES[link], on_off(flow),
            ', LAG %d' % lag if lag else '')
    if dtype == sw.STATS:
        port, _, _, tx, tx_bad, rx, rx_bad = struct.unpack('!BBBIIII', v)
        if not (tx or tx_bad or rx or rx_bad):
            return port, 'nothing sent or received'
        share = ' (%.1f %%)' % (100 * rx_bad / (rx + rx_bad)) if rx_bad else ''
        return port, 'sent %d good, %d bad; received %d good, %d bad%s' % (tx, tx_bad, rx, rx_bad, share)
    if dtype == sw.PVID:
        return struct.unpack('!B', v[:1])[0], 'VLAN %d' % struct.unpack('!H', v[1:])
    if dtype == sw.QOS_PRIORITY:
        port, priority = v
        return port, {0: '1 (lowest)', 1: '2', 2: '3', 3: '4 (highest)'}[priority]
    if dtype in (sw.RATE_IN, sw.RATE_OUT):
        port, _, value = struct.unpack('!BBI', v)
        return port, rate(value)
    if dtype == sw.STORM:
        port, _, *flags, value = struct.unpack('!BBBBBI', v)
        types = [n for n, f in zip(sw.STORM_TYPES, flags) if f]
        return port, '%s limited to %s' % (', '.join(types), rate(value)) if types and value else 'off'
    if dtype in (sw.LAG, sw.PORT_VLAN):
        number, members = struct.unpack('!BI', v)
        return None, '%s %d: ports %s' % ('LAG' if dtype == sw.LAG else 'VLAN', number, ranges(sw.unmask(members)))
    if dtype == sw.VLAN:
        number, members, tagged = struct.unpack('!HII', v[:sw.VLAN_HEAD])
        members, tagged = sw.unmask(members), sw.unmask(tagged)
        return None, 'VLAN %d "%s": untagged %s, tagged %s' % (
            number, v[sw.VLAN_HEAD:].split(b'\x00', 1)[0].decode('ascii'),
            ranges(p for p in members if p not in tagged), ranges(tagged))
    if dtype == sw.MTU_VLAN:
        state, uplink = v
        return None, 'on, uplink port %d' % uplink if state else 'off'
    if dtype == sw.QOS_MODE:
        mode, = v
        return None, {0: 'by port', 1: 'by 802.1p tag', 2: 'by DSCP and 802.1p tag'}[mode]
    if dtype == sw.MIRROR:
        state, dest, ingress, egress = struct.unpack('!BBII', v)
        return None, 'to port %d: ingress of %s, egress of %s' % (
            dest, ranges(sw.unmask(ingress)), ranges(sw.unmask(egress))) if state else 'off'
    if dtype == sw.IGMP_GROUPS:
        ip, vlan, ports = struct.unpack('!4sHI', v)
        return None, '%s in VLAN %d: ports %s' % (IPv4Address(ip), vlan, ranges(sw.unmask(ports)))
    raise ValueError('unknown setting')


def lines(dtype, values):
    """Text lines of one setting; ports with the same value share a line"""
    out, groups = [], {}
    for v in filter(None, values):
        try:
            port, text = describe(dtype, v)
        except (ValueError, KeyError, struct.error):
            port, text = None, 'raw ' + v.hex(':')
        if port is None:
            out.append(text)
        else:
            groups.setdefault(text, []).append(port)
    out += ['port %s: %s' % (ranges(ports), text) for text, ports in groups.items()]
    label = '%s [%d]' % (LABELS.get(dtype, '*** unknown ***'), dtype)
    if len(out) == 1:
        return ['%s: %s' % (label, out[0])]
    return [label + ':' + ('' if out else ' no entries')] + ['    ' + line for line in out]
