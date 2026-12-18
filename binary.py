"""Conversions between text and the binary forms used on the wire"""


def mac_to_bytes(mac):
    return bytes(int(byte, 16) for byte in mac.split(':'))


def mac_to_str(mac):
    return mac.hex(':')


def ports_to_mask(ports):
    """Port n is bit n-1"""
    return sum(1 << (port - 1) for port in set(ports))


def mask_to_ports(mask):
    return [bit + 1 for bit in range(mask.bit_length()) if mask >> bit & 1]


def to_cstring(text):
    return text.encode('ascii') + b'\x00'


def from_cstring(value):
    return value.split(b'\x00', 1)[0].decode('ascii', 'replace')
