import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import network
import protocol
import settings
import smrt
from fake_switch import FakeSwitch

INTERFACE = network.Interface('test0', '192.168.0.5', '01:01:01:01:01:01')


class FakeSocket:
    """Sending and receiving socket on a network with simulated switches"""

    def __init__(self, *switches):
        self.switches = switches
        self.unicast = True     # switches answer to their own address
        self.disturb = None     # function: list of replies -> list of packets that arrive
        self.sent = []          # (op code, target address)
        self.queue = []
        self.closed = False

    def sendto(self, packet, target):
        address, port = target
        assert port == 29808
        self.sent.append((protocol.decode(packet)[0]['op_code'], address))
        for switch in self.switches:
            own = '.'.join(map(str, switch.system.get(settings.IP, b'')))
            if address == network.BROADCAST or self.unicast and address == own:
                replies = switch.handle(packet)
                self.queue += self.disturb(replies) if self.disturb else replies

    def settimeout(self, seconds):
        pass

    def recv(self, _size):
        if not self.queue:
            raise TimeoutError
        return self.queue.pop(0)

    def close(self):
        self.closed = True

    def targets(self, op_code):
        return {address for code, address in self.sent if code == op_code}


class SwitchTest(unittest.TestCase):
    """Runs smrt.py against simulated switches"""

    def setUp(self):
        self.switch = FakeSwitch()
        self.socket = FakeSocket(self.switch)
        for target, value in (('network.choose_interface', lambda name: INTERFACE),
                              ('network.open_sockets', lambda interface: (self.socket, self.socket)),
                              ('time.sleep', lambda seconds: None)):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_smrt(self, *arguments, code=0, confirm=True, password='admin'):
        """Returns everything that was printed"""
        output = io.StringIO()
        options = ['-p', password, *(['-y'] if confirm else [])]
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = smrt.main([*options, *arguments])
        self.assertEqual(result, code, output.getvalue())
        return output.getvalue()

    def fails(self, message, *arguments, **options):
        """The command ends with this error and writes nothing"""
        before = list(self.switch.writes)
        self.assertIn(message, self.run_smrt(*arguments, code=1, **options))
        self.assertEqual(self.switch.writes, before)

    def wrong_usage(self, message, *arguments):
        """The argument parser refuses the command line"""
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            smrt.main(list(arguments))
        self.assertIn(message, errors.getvalue())

    def written(self):
        """Values of all writes since the last call"""
        values = [value.hex() for _, value in self.switch.writes]
        self.switch.writes.clear()
        return values

    def row(self, number, key=0):
        return self.switch.rows[number][key].hex()

    def path(self, name):
        """In a directory that is removed after the test"""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return os.path.join(directory.name, name)
