"""discovery.py, tp_analyse.py and the start of the programs"""
import contextlib
import io
import pathlib
import socket
import subprocess
import sys
import unittest
from unittest import mock

import discovery
import network
import protocol
import settings as st
import smrt
import tp_analyse
from fake_switch import FakeSwitch
from helpers import SwitchTest


class ProgramTest(unittest.TestCase):
    def test_start(self):
        directory = pathlib.Path(smrt.__file__).parent
        for arguments, expected in ((['smrt.py', '--help'], 'vlan-mode'), (['smrt.py', 'vlan', '-h'], '--tagged'),
                                    (['discovery.py', '--help'], '--command'), (['interfaces.py'], '127.0.0.1')):
            with self.subTest(arguments):
                result = subprocess.run([sys.executable, *arguments], cwd=directory, text=True,
                                        stdout=subprocess.PIPE, check=True)
                self.assertIn(expected, result.stdout)


class DiscoveryTest(SwitchTest):
    def discover(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(discovery.main(list(arguments)), 0)
        return output.getvalue()

    def test_list(self):
        self.switch.system[15] = b'\0\0'
        self.switch.system[17] = b'\1'
        self.socket.disturb = lambda replies: replies * 2  # heard on two interfaces
        output = self.discover()
        self.assertTrue(output.startswith("192.168.0.5\n01:01:01:01:01:01\n(1, 'type', 'TL-SG108E')\n"))
        self.assertIn("(4, 'ip_addr', '192.168.0.1')\n", output)
        self.assertIn("(15, 'flash_type', 'raw 00:00')\n(17, 'unknown', 'raw 01')\n", output)
        self.assertEqual(output.count('-' * 16), 1)

    def test_commands(self):
        self.assertEqual(self.discover('-c'), f'./smrt.py --switch-mac {FakeSwitch.MAC}\n')
        self.assertEqual(self.discover('-c', '-i', 'en0'), f'./smrt.py -i en0 --switch-mac {FakeSwitch.MAC}\n')

    def test_problem(self):
        with mock.patch('network.choose_interface', side_effect=network.InterfaceProblem('no such interface')), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(discovery.main([]), 1)
        self.assertEqual(errors.getvalue(), 'Error: no such interface\n')


class AnalyseTest(SwitchTest):
    def test_packets(self):
        packet = protocol.encode(dict(protocol.BLANK_HEADER, op_code=protocol.SET),
                                 [(st.PASSWORD, b'secret\0'), (st.LOOP, b'\1')])
        title, *lines = tp_analyse.packet_lines(packet)
        self.assertTrue(title.startswith("set {'version': 1"))
        self.assertEqual(lines, ['password [514]: (hidden)', 'Loop prevention [17152]: on'])
        self.assertEqual(tp_analyse.packet_lines(b'\1\2'), ['not a packet of this protocol: 01:02'])
        strange = protocol.encode(dict(protocol.BLANK_HEADER, op_code=9), [])
        self.assertTrue(tp_analyse.packet_lines(strange)[0].startswith('9 {'))

    def test_listening(self):
        """With real sockets on free ports, until Ctrl-C"""
        listeners = []
        open_listener = tp_analyse.open_listener

        def listen(_port):
            listeners.append(open_listener(0))
            return listeners[-1]
        calls = []

        def select_once(sockets, *_):
            if calls:
                raise KeyboardInterrupt
            calls.append(1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b'hello', ('127.0.0.1', sockets[1].getsockname()[1]))
            return [sockets[1]], [], []
        with mock.patch.object(tp_analyse, 'open_listener', listen), mock.patch('select.select', select_once), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            tp_analyse.main()
        self.assertEqual(output.getvalue(), '--- from 127.0.0.1\nnot a packet of this protocol: 68:65:6c:6c:6f\n')
        self.assertEqual([listener.fileno() for listener in listeners], [-1, -1])
