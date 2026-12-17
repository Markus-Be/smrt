#!/usr/bin/env python3

import struct
import socket, random, logging, sys, time

from interfaces import list_interfaces
from protocol import Protocol
from binary import byte2ports,mac_to_str,mac_to_bytes

logger = logging.getLogger(__name__)

class ConnectionProblem(Exception):
    pass

class InterfaceProblem(Exception):
    pass

class Network:

    BROADCAST_ADDR = "255.255.255.255"
    UDP_SEND_TO_PORT = 29808
    UDP_RECEIVE_FROM_PORT = 29809
    switch_ip = None  # set by use_unicast(): requests go to this address only

    def __init__(self, interface=None, switch_mac="00:00:00:00:00:00"):

        # Normally, this module will be initialized with the MAC address of the switch we want to talk to
        # There are however two other modes that might be used:
        # - Specify MAC address fe:ff:ff:ff:ff:ff to go into broadcast listen mode. We use this to snoop on bidirectional traffic
        # - Specify MAC address ff:ff:ff:ff:ff:ff to go into "fake switch" mode, where we reply to other clients

        self.switch_mac = switch_mac
        self.interface, self.ip_address, self.host_mac = self.get_interface(interface)

        self.sequence_id = random.randint(0, 1000)

        self.header = Protocol.header["blank"].copy()
        self.header.update({
          'sequence_id': self.sequence_id,
          'host_mac':   mac_to_bytes(self.host_mac),
          'switch_mac': mac_to_bytes(self.switch_mac),
        })

        # Sending socket
        self.ss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        if switch_mac == "fe:ff:ff:ff:ff:ff" or switch_mac == "ff:ff:ff:ff:ff:ff":
            self.ss.bind((Network.BROADCAST_ADDR, Network.UDP_SEND_TO_PORT))
            self.ss.settimeout(10)
        else:
            self.ss.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if sys.platform == "darwin":
                # macOS cannot bind to 255.255.255.255: use one wildcard socket
                # for both directions, pinned to the interface (IP_BOUND_IF = 25)
                self.ss.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(self.interface))
                self.ss.bind(("", Network.UDP_RECEIVE_FROM_PORT))
                self.ss.settimeout(10)
                self.rs = self.ss
                return
            self.ss.bind((self.ip_address, Network.UDP_RECEIVE_FROM_PORT))

        # Receiving socket
        self.rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        if switch_mac == "ff:ff:ff:ff:ff:ff":
            # This is a signal that we'll be operating in fake switch mode, rather than sending out commands
            # For this, we need to switch the way that the recieving socket binds, to bind locally instead.
            self.rs.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self.rs.bind((self.ip_address, Network.UDP_SEND_TO_PORT))

        else:

            # Receiving socket
            self.rs.bind((Network.BROADCAST_ADDR, Network.UDP_RECEIVE_FROM_PORT))
            self.rs.settimeout(10)

    def get_interface(self, interface=None):
        found = list_interfaces()
        logger.debug("interfaces: " + repr(found))
        if interface is None:
            usable = [name for name, info in found.items() if {'mac', 'ip', 'broadcast'} <= info.keys()]
            if len(usable) != 1:
                msg = ["found %d usable interfaces. Use -i or --interface to specify the name" % len(usable)]
                msg.append("Interfaces:")
                for name in usable:
                    msg.append("    %r %s" % (name, found[name]['ip']))
                raise InterfaceProblem("\n".join(msg))
            interface = usable[0]
        elif interface not in found:
            raise InterfaceProblem("no such interface: " + interface)

        info = found[interface]
        for key, text in (('ip', 'IPv4 address'), ('mac', 'MAC address'), ('broadcast', 'broadcast address')):
            if key not in info:
                raise InterfaceProblem("%s has no %s" % (interface, text))

        logger.debug("get_interface: %s %s %s " % (interface, info['ip'], info['mac']))

        return interface, info['ip'], info['mac']

    def send(self, op_code, payload):
        self.sequence_id = (self.sequence_id + 1) % 1000
        self.header.update({
          'sequence_id': self.sequence_id,
          'op_code': op_code,
        })
        packet = Protocol.assemble_packet(self.header, payload)
        logger.debug('Sending Packet: ' + packet.hex())
        packet = Protocol.encode(packet)
        logger.debug('Sending Header:  ' + str(self.header))
        logger.debug('Sending Payload: ' + str(payload))
        if self.switch_mac == "ff:ff:ff:ff:ff:ff":
            self.rs.sendto(packet, (Network.BROADCAST_ADDR, Network.UDP_RECEIVE_FROM_PORT))
        else:
            # discovery has to reach every switch and carries no login
            unicast = self.switch_ip and op_code != Protocol.DISCOVERY
            self.ss.sendto(packet, (self.switch_ip if unicast else Network.BROADCAST_ADDR,
                                    Network.UDP_SEND_TO_PORT))

    def setHeader(self, header):
      self.header = header

    def receive(self):
        data = self.receive_socket(self.rs)
        if data:
            data = Protocol.decode(data)
            logger.debug('Receive Packet: ' + data.hex())
            header, payload = Protocol.split(data)
            header, payload = Protocol.interpret_header(header), Protocol.interpret_payload(payload)
            logger.debug('Received Header:  ' + str(header))
            logger.debug('Received Payload: ' + str(payload))
            self.header['token_id'] = header['token_id']
            return header, payload
        else:
            raise ConnectionProblem()

    def receive_socket(self, socket):
        data = False
        try:
            data, addr = socket.recvfrom(4096)
        except OSError:
            return False
        return data

    def set_switch_mac(self, mac):
        self.switch_mac = mac
        self.header['switch_mac'] = mac_to_bytes(mac)

    def discover(self, mac=None, seconds=3):
        """{mac: [(type, bytes)]} of all switches, or only of one as soon as it answers"""
        self.drain()
        self.send(Protocol.DISCOVERY, [])
        found = {}
        for header, tlvs in self.collect(Protocol.SET, seconds):
            key = mac_to_str(header['switch_mac'])
            # a late reply to another request has the same op code, but no MAC in it
            if not any(t == Protocol.get_id('mac') for t, _ in tlvs):
                continue
            if mac is None or key == mac:
                found[key] = tlvs
                if mac:
                    break
        return found

    def use_unicast(self, tlvs):
        """Send requests to the switch only, not to everybody: they contain the login.

        `tlvs` is its discovery reply. Returns None, or why broadcast is still used.
        """
        self.switch_ip = None
        raw = dict(tlvs)
        ip, mask = (raw.get(Protocol.get_id(k), b'') for k in ('ip_addr', 'ip_mask'))
        if len(ip) != 4 or len(mask) != 4:
            return "it does not report its IP address"
        address = socket.inet_ntoa(ip)
        own = socket.inet_aton(self.ip_address)
        if any((a ^ b) & m for a, b, m in zip(own, ip, mask)):
            return "its address %s is not in the network of this computer (%s)" % (address, self.ip_address)
        self.switch_ip = address
        for _ in range(2):  # the first packet may get lost while the address is resolved
            try:
                self.exchange(Protocol.GET, [(Protocol.get_id('get_token_id'), b'')], seconds=2)
                return None
            except (ConnectionProblem, OSError):
                pass
        self.switch_ip = None
        return "it does not answer requests to %s" % address

    def drain(self):
        """Throw away late replies, so they are not taken for the next answer"""
        timeout = self.rs.gettimeout()
        self.rs.setblocking(False)
        try:
            while self.receive_socket(self.rs):
                pass
        finally:
            self.rs.settimeout(timeout)

    def collect(self, op_code, seconds):
        """Yield (header, [(type, bytes)]) of every valid reply with this op code"""
        deadline = time.monotonic() + seconds
        timeout = self.rs.gettimeout()
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                self.rs.settimeout(left)
                data = self.receive_socket(self.rs)
                if not data:
                    return
                try:
                    header, payload = Protocol.split(Protocol.decode(data))
                    header = Protocol.interpret_header(header)
                    tlvs = Protocol.split_tlvs(payload)
                except (AssertionError, ValueError, struct.error):
                    continue
                logger.debug('Received Header:  ' + str(header))
                logger.debug('Received Payload: ' + str([(t, v.hex()) for t, v in tlvs]))
                if header['op_code'] == op_code:
                    yield header, tlvs
        finally:
            self.rs.settimeout(timeout)

    def exchange(self, op_code, payload, seconds=5):
        """Send one request, return (header, [(type, bytes)]) of this switch's reply"""
        self.drain()
        self.send(op_code, payload)
        wanted = {Protocol.DISCOVERY: Protocol.SET, Protocol.GET: Protocol.SET,
                  Protocol.LOGIN: Protocol.RETURN}[op_code]
        result, previous, foreign = [], None, 0
        for header, tlvs in self.collect(wanted, seconds):
            # everybody on the network sees every reply: take only the one to this request
            if header['switch_mac'] != self.header['switch_mac']:
                continue
            if any(header[k] != self.header[k] for k in ('host_mac', 'sequence_id')):
                logger.debug('Ignoring a reply to another request: ' + str(header))
                foreign += 1
                continue
            # a computer with two interfaces on the network gets every packet twice
            if (header, tlvs) == previous:
                continue
            previous = (header, tlvs)
            self.header['token_id'] = header['token_id']
            result += tlvs
            # 1 = more packets follow
            if header['fragment_offset'] != 1:
                return header, result
        raise ConnectionProblem("no reply from switch " + self.switch_mac + (
            " (but %d with another sequence number or host MAC, see -l debug)" % foreign if foreign else ""))

    def query(self, op_code, payload):
        self.send(op_code, payload)
        header, payload = self.receive()
        return header, payload

    def login_dict(self, username, password):
        return [
            (Protocol.get_id('username'), username.encode('ascii') + b'\x00'),
            (Protocol.get_id('password'), password.encode('ascii') + b'\x00'),
        ]

    def login(self, username, password):
        self.query(Protocol.GET, [(Protocol.get_id("get_token_id"), b'')])
        self.query(
            Protocol.LOGIN,
            self.login_dict(username, password)
        )

    def set(self, username, password, payload):
        self.query(Protocol.GET, [(Protocol.get_id("get_token_id"), b'')])
        real_payload = self.login_dict(username, password)
        real_payload += payload
        header, payload = self.query(
            Protocol.LOGIN,
            real_payload
        )
        return header, payload
