"""Sockets and the exchange of requests and replies with switches"""
import contextlib
import logging
import random
import socket
import sys
import time
from typing import NamedTuple

import protocol
import settings
from binary import mac_to_bytes, mac_to_str
from interfaces import list_interfaces

BROADCAST = '255.255.255.255'
SWITCH_PORT = 29808
HOST_PORT = 29809
IP_BOUND_IF = 25  # macOS, missing in the socket module
MAX_PACKET = 4096

logger = logging.getLogger(__name__)


class ConnectionProblem(Exception):
    pass


class InterfaceProblem(Exception):
    pass


class Interface(NamedTuple):
    name: str
    ip: str
    mac: str


def choose_interface(name=None):
    """The interface with this name, or the only one that can be used"""
    found = list_interfaces()
    logger.debug("interfaces: %s", found)
    if name is None:
        usable = [n for n, info in found.items() if {'ip', 'mac', 'broadcast'} <= info.keys()]
        if len(usable) != 1:
            lines = [f"found {len(usable)} usable interfaces. Use -i or --interface to specify the name",
                     "Interfaces:", *(f"    {n} {found[n]['ip']}" for n in usable)]
            raise InterfaceProblem('\n'.join(lines))
        name = usable[0]
    elif name not in found:
        raise InterfaceProblem(f"no such interface: {name}")
    info = found[name]
    for key, label in (('ip', 'IPv4 address'), ('mac', 'MAC address'), ('broadcast', 'broadcast address')):
        if key not in info:
            raise InterfaceProblem(f"{name} has no {label}")
    return Interface(name, info['ip'], info['mac'])


def open_sockets(interface):
    """(sending socket, receiving socket); switches send their replies to everybody"""
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if sys.platform == 'darwin':
        # macOS cannot bind to the broadcast address: one socket for both directions
        sender.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface.name))
        sender.bind(('', HOST_PORT))
        return sender, sender
    sender.bind((interface.ip, HOST_PORT))
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind((BROADCAST, HOST_PORT))
    return sender, receiver


def readable(tlvs):
    """For debug output, which people pass on: without the login"""
    return [(number, '(hidden)' if number in settings.SECRETS else value.hex(':')) for number, value in tlvs]


class Network:
    """Talks to one switch at a time, see set_switch()"""

    def __init__(self, interface=None):
        self.interface = choose_interface(interface)
        self.switch_ip = None  # None: requests are broadcast, see use_unicast()
        self.header = dict(protocol.BLANK_HEADER, host_mac=mac_to_bytes(self.interface.mac),
                           sequence_id=random.randrange(1000))
        self.sender, self.receiver = open_sockets(self.interface)

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        self.sender.close()
        self.receiver.close()

    @property
    def switch_mac(self):
        return mac_to_str(self.header['switch_mac'])

    def set_switch(self, mac):
        self.header['switch_mac'] = mac_to_bytes(mac)

    def discover(self, mac=None, seconds=3):
        """{mac: [(type, value)]} of all switches, or only of one as soon as it answers"""
        self.drain()
        self.send(protocol.DISCOVERY, [])
        found = {}
        for header, tlvs in self.replies(protocol.DISCOVERY, seconds):
            # a late reply to another request has the same op code, but no MAC in it
            if not any(number == settings.MAC for number, _ in tlvs):
                continue
            key = mac_to_str(header['switch_mac'])
            if mac in (None, key):
                found[key] = tlvs
            if key == mac:
                break
        return found

    def use_unicast(self, tlvs):
        """Send requests to the switch only, not to everybody: they contain the login.

        `tlvs` is its discovery reply. Returns None, or why broadcast is still used.
        """
        self.switch_ip = None
        found = dict(tlvs)
        ip, mask = found.get(settings.IP, b''), found.get(settings.MASK, b'')
        if len(ip) != 4 or len(mask) != 4:
            return "it does not report its IP address"
        address = socket.inet_ntoa(ip)
        own = socket.inet_aton(self.interface.ip)
        if any((a ^ b) & m for a, b, m in zip(own, ip, mask)):
            return f"its address {address} is not in the network of this computer ({self.interface.ip})"
        self.switch_ip = address
        for _ in range(2):  # the first packet may get lost while the address is resolved
            with contextlib.suppress(ConnectionProblem, OSError):
                self.exchange(protocol.GET, [(settings.TOKEN, b'')], seconds=2)
                return None
        self.switch_ip = None
        return f"it does not answer requests to {address}"

    def exchange(self, op_code, tlvs, seconds=5):
        """Send one request, return (header, [(type, value)]) of this switch's reply"""
        self.drain()
        self.send(op_code, tlvs)
        result, previous, foreign = [], None, 0
        for reply in self.replies(op_code, seconds):
            header, values = reply
            # everybody on the network sees every reply: take only the one to this request
            if header['switch_mac'] != self.header['switch_mac']:
                continue
            if any(header[key] != self.header[key] for key in ('host_mac', 'sequence_id')):
                logger.debug("that was a reply to another request")
                foreign += 1
                continue
            # a computer with two interfaces on the network gets every packet twice
            if reply == previous:
                continue
            previous = reply
            self.header['token_id'] = header['token_id']
            result += values
            if header['fragment_offset'] != 1:
                return header, result
        hint = f" (but {foreign} with another sequence number or host MAC, see -l debug)" if foreign else ""
        raise ConnectionProblem(f"no reply from switch {self.switch_mac}{hint}")

    def send(self, op_code, tlvs):
        self.header.update(op_code=op_code, sequence_id=(self.header['sequence_id'] + 1) % 1000)
        # discovery has to reach every switch and carries no login
        target = BROADCAST if op_code == protocol.DISCOVERY or not self.switch_ip else self.switch_ip
        logger.debug("to %s: %s %s", target, self.header, readable(tlvs))
        self.sender.sendto(protocol.encode(self.header, tlvs), (target, SWITCH_PORT))

    def replies(self, op_code, seconds):
        """Yield (header, [(type, value)]) of every valid reply to this kind of request"""
        deadline = time.monotonic() + seconds
        while True:
            data = self.receive(deadline - time.monotonic())
            if data is None:
                return
            try:
                header, tlvs = protocol.decode(data)
            except ValueError as e:
                logger.debug("ignored %s: %s", data.hex(), e)
                continue
            logger.debug("from switch: %s %s", header, readable(tlvs))
            if header['op_code'] == protocol.REPLY_TO[op_code]:
                yield header, tlvs

    def receive(self, seconds):
        """One packet, or None if there is none in time"""
        self.receiver.settimeout(max(seconds, 0))
        try:
            return self.receiver.recv(MAX_PACKET)
        except (TimeoutError, socket.timeout, BlockingIOError):
            return None

    def drain(self):
        """Throw away late replies, so they are not taken for the next answer"""
        while self.receive(0) is not None:
            pass
