#!/usr/bin/env python3
"""Show the broadcast traffic between switches and their management software"""
import contextlib
import select
import socket

import describe
import protocol
from network import HOST_PORT, MAX_PACKET, SWITCH_PORT

OP_NAMES = {protocol.DISCOVERY: 'discovery', protocol.GET: 'get', protocol.REPLY: 'reply',
            protocol.SET: 'set', protocol.SET_REPLY: 'set reply'}


def open_listener(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('', port))
    return listener


def packet_lines(data):
    try:
        header, tlvs = protocol.decode(data)
    except ValueError as e:
        return [f"{e}: {data.hex(':')}"]
    return [f"{OP_NAMES.get(header['op_code'], header['op_code'])} {header}", *describe.reply_lines(tlvs)]


def main():
    listeners = [open_listener(port) for port in (SWITCH_PORT, HOST_PORT)]
    with contextlib.suppress(KeyboardInterrupt):
        while True:
            for listener in select.select(listeners, [], [])[0]:
                data, (address, _) = listener.recvfrom(MAX_PACKET)
                print(f"--- from {address}", *packet_lines(data), sep='\n')
    for listener in listeners:
        listener.close()


if __name__ == '__main__':
    main()
