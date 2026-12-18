"""Addresses of the network interfaces, standard library only (Linux and macOS/BSD)"""
import ctypes
import os
import socket
import sys

LINUX = sys.platform.startswith('linux')
IFF_BROADCAST = 0x2


class IfAddrs(ctypes.Structure):
    pass


IfAddrs._fields_ = [
    ('next', ctypes.POINTER(IfAddrs)), ('name', ctypes.c_char_p), ('flags', ctypes.c_uint),
    ('addr', ctypes.c_void_p), ('netmask', ctypes.c_void_p), ('broadcast', ctypes.c_void_p),
    ('data', ctypes.c_void_p)]


def parse_sockaddr(read):
    """('ip' or 'mac', address) from a sockaddr, or None. read(n) returns its first n bytes"""
    head = read(2)
    # Linux: 16 bit family. BSD: one byte length, one byte family
    family = int.from_bytes(head, sys.byteorder) if LINUX else head[1]
    if family == socket.AF_INET:
        return 'ip', socket.inet_ntoa(read(8)[4:8])
    if LINUX and family == 17:        # sockaddr_ll: length at 11, address from 12
        start, length = 12, read(12)[11]
    elif not LINUX and family == 18:  # sockaddr_dl: name length at 5, address length at 6, both from 8
        name_length, length = read(7)[5:7]
        start = 8 + name_length
    else:
        return None
    return ('mac', read(start + 6)[start:].hex(':')) if length == 6 else None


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
        return parse_sockaddr(lambda count: ctypes.string_at(pointer, count)) if pointer else None

    found = {}
    try:
        node = first
        while node:
            entry = node.contents
            info = found.setdefault(os.fsdecode(entry.name), {})
            kind, address = parse(entry.addr) or (None, None)
            if kind and kind not in info:
                info[kind] = address
                if kind == 'ip' and entry.flags & IFF_BROADCAST and entry.broadcast:
                    info['broadcast'] = parse(entry.broadcast)[1]
            node = entry.next
    finally:
        libc.freeifaddrs(first)
    return found


def main():
    for name, info in list_interfaces().items():
        print(name, *(f'{key}={value}' for key, value in info.items()))


if __name__ == '__main__':
    main()
