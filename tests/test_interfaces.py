import contextlib
import ctypes
import io
import select
import socket
import sys
import unittest
from unittest import mock

import interfaces
import network

USABLE = {'ip': '10.0.0.5', 'mac': '00:00:00:00:00:05', 'broadcast': '10.0.0.255'}


class InterfacesTest(unittest.TestCase):
    def test_this_computer(self):
        found = interfaces.list_interfaces()
        loopback = [info for info in found.values() if info.get('ip') == '127.0.0.1']
        self.assertTrue(loopback)
        self.assertNotIn('broadcast', loopback[0])

    def libc(self, *entries):
        """A C library that reports these interfaces: (name, flags, address, broadcast address)"""
        buffers = [[address and ctypes.create_string_buffer(address, 32) for address in entry[2:]] for entry in entries]
        nodes = (interfaces.IfAddrs * len(entries))()
        for i, (name, flags, *_) in enumerate(entries):
            nodes[i].name, nodes[i].flags = name, flags
            nodes[i].addr, nodes[i].broadcast = (b and ctypes.addressof(b) for b in buffers[i])
            if i + 1 < len(entries):
                nodes[i].next = ctypes.pointer(nodes[i + 1])
        self.memory = buffers, nodes

        def getifaddrs(first):
            first._obj.contents = nodes[0]
            return 0
        library = mock.Mock()
        library.getifaddrs = mock.Mock(side_effect=getifaddrs)
        return library

    def test_list(self):
        def ip(last):
            return bytes([16, 2, 0, 0, 10, 0, 0, last]) + bytes(8)

        def mac(last):
            return bytes([20, 18, 4, 0, 6, 0, 6, 0, 0, 0, 0, 0, 0, last]) + bytes(6)
        library = self.libc(
            (b'a', 3, None, None), (b'a', 3, mac(1), None), (b'a', 3, ip(1), ip(255)),
            (b'a', 3, ip(2), ip(254)), (b'a', 3, mac(2), None),       # only the first address of each kind
            (b'b', 1, ip(3), ip(255)), (b'c', 2, ip(4), None))        # no broadcast interface; no address
        with mock.patch.object(ctypes, 'CDLL', return_value=library), mock.patch.object(interfaces, 'LINUX', False):
            found = interfaces.list_interfaces()
        self.assertEqual(found, {'a': {'mac': '00:00:00:00:00:01', 'ip': '10.0.0.1', 'broadcast': '10.0.0.255'},
                                 'b': {'ip': '10.0.0.3'}, 'c': {'ip': '10.0.0.4'}})
        library.freeifaddrs.assert_called_once()

    def test_system_error(self):
        libc = mock.Mock(getifaddrs=mock.Mock(return_value=-1))
        with mock.patch.object(ctypes, 'CDLL', return_value=libc), self.assertRaises(OSError):
            interfaces.list_interfaces()

    def parse(self, data, linux):
        with mock.patch.object(interfaces, 'LINUX', linux):
            return interfaces.parse_sockaddr(lambda count: data[:count])

    def test_linux_addresses(self):
        family = (17).to_bytes(2, sys.byteorder)
        packet = family + bytes.fromhex('0000 02000000 0100 00 06 aabbccddeeff 0000')
        self.assertEqual(self.parse(packet, True), ('mac', 'aa:bb:cc:dd:ee:ff'))
        no_mac = family + bytes.fromhex('0000 02000000 0100 00 00 000000000000 0000')
        self.assertIsNone(self.parse(no_mac, True))
        inet = (2).to_bytes(2, sys.byteorder) + bytes([0, 0, 192, 168, 0, 5]) + bytes(8)
        self.assertEqual(self.parse(inet, True), ('ip', '192.168.0.5'))
        for other in (10, 18):
            self.assertIsNone(self.parse(other.to_bytes(2, sys.byteorder) + b'\6' * 24, True))

    def test_macos_addresses(self):
        link = bytes([20, 18, 4, 0, 6, 3, 6, 0]) + b'en0' + bytes.fromhex('aabbccddeeff') + bytes(3)
        self.assertEqual(self.parse(link, False), ('mac', 'aa:bb:cc:dd:ee:ff'))
        inet = bytes([16, 2, 0, 0, 192, 168, 0, 5]) + bytes(8)
        self.assertEqual(self.parse(inet, False), ('ip', '192.168.0.5'))
        self.assertIsNone(self.parse(bytes([28, 17]) + b'\6' * 26, False))


class ChooseInterfaceTest(unittest.TestCase):
    def choose(self, found, name=None):
        with mock.patch('network.list_interfaces', return_value=found):
            return network.choose_interface(name)

    def test_usable(self):
        found = {'lo': {'ip': '127.0.0.1', 'mac': '00:00:00:00:00:00'}, 'eth0': USABLE}
        self.assertEqual(self.choose(found), ('eth0', '10.0.0.5', '00:00:00:00:00:05'))
        self.assertEqual(self.choose({**found, 'eth1': USABLE}, 'eth1').name, 'eth1')

    def test_problems(self):
        for found, name, message in (
                ({}, None, 'found 0 usable'),
                ({'a': USABLE, 'b': USABLE}, None, 'found 2 usable interfaces(.|\n)*a 10.0.0.5\n +b 10.0.0.5'),
                ({'a': USABLE}, 'b', 'no such interface: b'),
                ({'a': {}}, 'a', 'a has no IPv4 address'),
                ({'a': {'ip': '1.2.3.4'}}, 'a', 'no MAC address'),
                ({'a': {'ip': '1.2.3.4', 'mac': 'x'}}, 'a', 'no broadcast address')):
            with self.subTest(message), self.assertRaisesRegex(network.InterfaceProblem, message):
                self.choose(found, name)


class SocketTest(unittest.TestCase):
    def open(self, platform):
        interface = network.Interface('en0', '10.0.0.5', '')
        created = [mock.Mock(), mock.Mock()]
        with mock.patch.object(sys, 'platform', platform), \
                mock.patch.object(socket, 'if_nametoindex', return_value=7), \
                mock.patch.object(socket, 'socket', side_effect=created):
            return created, network.open_sockets(interface)

    def test_linux(self):
        created, (sender, receiver) = self.open('linux')
        self.assertEqual([sender, receiver], created)
        sender.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sender.bind.assert_called_once_with(('10.0.0.5', 29809))
        receiver.bind.assert_called_once_with(('255.255.255.255', 29809))

    def test_macos(self):
        """Binding to the broadcast address fails there (issue 3 of philippechataignon/smrt)"""
        created, (sender, receiver) = self.open('darwin')
        self.assertIs(sender, created[0])
        self.assertIs(receiver, sender)
        sender.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sender.setsockopt.assert_any_call(socket.IPPROTO_IP, 25, 7)
        sender.bind.assert_called_once_with(('', 29809))

    def test_real_sockets(self):
        """A packet goes through the real socket of the operating system"""
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        with mock.patch('network.open_sockets', return_value=(listener, listener)), \
                mock.patch('network.choose_interface', return_value=network.Interface('x', '1.2.3.4', '0:0:0:0:0:1')), \
                network.Network() as net:
            self.assertIsNone(net.receive(0))
            self.assertIsNone(net.receive(0.01))
            net.sender.sendto(b'late', listener.getsockname())
            select.select([listener], [], [], 5)  # macOS delivers it a moment later
            net.drain()
            self.assertIsNone(net.receive(0))
            net.sender.sendto(b'hello', listener.getsockname())
            self.assertEqual(net.receive(5), b'hello')
        self.assertEqual(listener.fileno(), -1)

    def test_print(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            interfaces.main()
        self.assertIn('127.0.0.1', output.getvalue())
