"""Addresses of the network interfaces, standard library only (Linux and macOS/BSD)"""
import ctypes
import os
import socket
import sys

LINUX = sys.platform.startswith('linux')
AF_LINK = 17 if LINUX else 18
IFF_BROADCAST = 0x2


class IfAddrs(ctypes.Structure):
    pass


IfAddrs._fields_ = [
    ('next', ctypes.POINTER(IfAddrs)), ('name', ctypes.c_char_p), ('flags', ctypes.c_uint),
    ('addr', ctypes.c_void_p), ('netmask', ctypes.c_void_p), ('broadcast', ctypes.c_void_p),
    ('data', ctypes.c_void_p)]


def parse_sockaddr(read, linux=LINUX):
    """(family, address) from a sockaddr; read(n) returns its first n bytes"""
    head = read(2)
    # Linux: 16 bit family. BSD: one byte length, one byte family
    family = int.from_bytes(head, sys.byteorder) if linux else head[1]
    if family == socket.AF_INET:
        return family, socket.inet_ntoa(read(8)[4:8])
    if family == (17 if linux else 18):
        if linux:  # sockaddr_ll: length at 11, address from 12
            start, length = 12, read(12)[11]
        else:      # sockaddr_dl: name length at 5, address length at 6, both from 8
            name, length = read(7)[5:7]
            start = 8 + name
        if length == 6:
            return family, read(start + 6)[start:].hex(':')
    return family, None


def list_interfaces():
    """{name: {'mac': ..., 'ip': ..., 'broadcast': ...}}, first address of each kind"""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(IfAddrs))]
    libc.freeifaddrs.argtypes = [ctypes.POINTER(IfAddrs)]
    libc.freeifaddrs.restype = None
    first = ctypes.POINTER(IfAddrs)()
    if libc.getifaddrs(ctypes.byref(first)):
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    def parse(pointer):
        return parse_sockaddr(lambda n: ctypes.string_at(pointer, n))

    found = {}
    try:
        node = first
        while node:
            entry = node.contents
            info = found.setdefault(os.fsdecode(entry.name), {})
            if entry.addr:
                family, address = parse(entry.addr)
                if family == AF_LINK and address:
                    info.setdefault('mac', address)
                elif family == socket.AF_INET and 'ip' not in info:
                    info['ip'] = address
                    if entry.flags & IFF_BROADCAST and entry.broadcast:
                        info['broadcast'] = parse(entry.broadcast)[1]
            node = entry.next
    finally:
        libc.freeifaddrs(first)
    return found


if __name__ == '__main__':
    for name, info in list_interfaces().items():
        print(name, info)
