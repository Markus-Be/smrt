"""Discovery, the choice of replies, and who gets to see the login"""
import logging
import os
import struct
from unittest import mock

import network
import protocol
import settings as st
from fake_switch import FakeSwitch
from helpers import SwitchTest

BROADCAST = network.BROADCAST
MAC = FakeSwitch.MAC


class NetworkTest(SwitchTest):
    def second_switch(self):
        other = FakeSwitch()
        other.system.update({st.MAC: b'\3' * 6, st.HOSTNAME: b'attic\0', st.IP: bytes([192, 168, 0, 2])})
        self.socket.switches += (other,)
        return other

    def test_sockets_are_closed(self):
        sockets = mock.Mock(), mock.Mock()
        with mock.patch('network.open_sockets', return_value=sockets), network.Network():
            pass
        for sock in sockets:
            sock.close.assert_called_once_with()

    def test_no_switch(self):
        self.socket.switches = ()
        self.fails('found 0 switches\n', 'info')
        self.fails('no reply from switch ' + MAC, '-s', MAC, 'info')

    def test_several_switches(self):
        other = self.second_switch()
        output = self.run_smrt('info', code=1)
        self.assertIn('found 2 switches, choose one with -s', output)
        self.assertIn('03:03:03:03:03:03 attic 192.168.0.2', output)
        self.run_smrt('-s', '03-03-03-03-03-03', 'loop', 'on')
        self.assertEqual(other.rows[st.LOOP][0], b'\1')
        self.assertEqual(self.row(st.LOOP), '00')

    def test_discovery_is_repeated(self):
        handle, count = self.switch.handle, []

        def lossy(packet):
            count.append(1)
            return handle(packet) if len(count) > 1 else []
        self.switch.handle = lossy
        self.run_smrt('loop')

    def test_login_goes_to_the_switch_only(self):
        self.assertNotIn('warning', self.run_smrt('loop', 'on'))
        self.assertEqual(self.socket.targets(protocol.DISCOVERY), {BROADCAST})
        self.assertEqual(self.socket.targets(protocol.GET), {'192.168.0.1'})
        self.assertEqual(self.socket.targets(protocol.SET), {'192.168.0.1'})

    def test_broadcast_on_request(self):
        self.assertNotIn('warning', self.run_smrt('-b', 'loop'))
        self.assertEqual(self.socket.targets(protocol.SET), {BROADCAST})

    def test_broadcast_if_there_is_no_direct_reply(self):
        self.socket.unicast = False
        self.assertIn('warning: the login is broadcast', self.run_smrt('loop'))
        self.assertEqual(self.socket.targets(protocol.SET), {BROADCAST})

    def test_broadcast_to_another_network(self):
        for address, mask, reachable in (((192, 168, 1, 1), (255, 255, 255, 0), False),
                                         ((192, 168, 1, 1), (255, 255, 0, 0), True)):
            self.switch.system.update({st.IP: bytes(address), st.MASK: bytes(mask)})
            warned = 'not in the network of this computer (192.168.0.5)' in self.run_smrt('loop')
            self.assertEqual(warned, not reachable)

    def test_broadcast_without_address(self):
        for number in (st.IP, st.MASK):
            switch = FakeSwitch()
            del switch.system[number]
            self.socket.switches = (switch,)
            self.assertIn('does not report its IP address', self.run_smrt('-s', MAC, 'loop'))

    def changed(self, packet, tlvs=None, **fields):
        header, values = protocol.decode(packet)
        return protocol.encode({**header, **fields}, values if tlvs is None else tlvs)

    def test_replies_to_others_are_ignored(self):
        """Issues 7 and 8 of philippechataignon/smrt"""
        def disturb(replies):
            lie = [(st.LOOP, b'\1'), (st.CONFIG_FILE, b'wrong')]
            noise = [b'noise']
            for reply in replies:
                header, _ = protocol.decode(reply)
                noise += [self.changed(reply, lie, sequence_id=header['sequence_id'] - 1),
                          self.changed(reply, lie, host_mac=b'\x09' * 6),
                          self.changed(reply, lie, switch_mac=b'\x07' * 6),
                          self.changed(reply, lie, op_code=protocol.SET)]
            return noise + [reply for reply in replies for _ in range(2)]  # two interfaces: everything twice
        self.socket.disturb = disturb
        self.assertIn('prevention off', self.run_smrt('-s', MAC, 'loop'))
        self.assertIn('1500 bytes', self.run_smrt('-s', MAC, 'backup', self.path('config')))

    def test_late_replies_are_thrown_away(self):
        """Even one with the same sequence number, which repeats after 1000 requests"""
        with network.Network() as net:
            net.set_switch(MAC)
            for number in (st.MAC, st.TOKEN):
                header = dict(net.header, op_code=protocol.REPLY, sequence_id=net.header['sequence_id'] + 1)
                self.socket.queue.append(protocol.encode(header, [(number, b'late')]))
                if number == st.MAC:
                    self.assertEqual(dict(net.discover(MAC)[MAC])[st.MAC], b'\2' * 6)
                else:
                    self.assertEqual(net.exchange(protocol.GET, [(st.TOKEN, b'')])[1], [])

    def test_discovery_stops_at_the_wanted_switch(self):
        self.second_switch()
        with network.Network() as net:
            self.assertEqual(list(net.discover(MAC)), [MAC])
            self.assertEqual(len(self.socket.queue), 1)
            self.assertEqual(len(net.discover()), 2)

    def test_discovery_ignores_other_replies(self):
        self.socket.disturb = lambda replies: [self.changed(reply, [(st.LOOP, b'\1')]) for reply in replies] + replies
        with network.Network() as net:
            self.assertIn((st.MAC, b'\2' * 6), net.discover(MAC)[MAC])

    def test_first_direct_request_may_get_lost(self):
        self.switch.lose_once = {st.TOKEN}
        self.assertNotIn('warning', self.run_smrt('loop'))

    def test_waiting_time(self):
        """Noise on the network does not prolong the waiting time"""
        waited = []
        with network.Network() as net, mock.patch('time.monotonic', side_effect=[100, 101, 104, 107]), \
                mock.patch.object(net, 'receive', side_effect=lambda s: waited.append(s) or (b'' if s > 0 else None)):
            self.assertEqual(list(net.replies(protocol.GET, 5)), [])
        self.assertEqual(waited, [4, 1, -2])

    def test_hint_at_foreign_replies(self):
        self.socket.disturb = lambda replies: [self.changed(reply, host_mac=b'\x09' * 6) for reply in replies]
        self.fails('Error: no reply from switch 02:02:02:02:02:02 (but 1 with another sequence number or host MAC',
                   '-b', 'loop')

    def test_sequence_numbers(self):
        numbers = []
        handle = self.switch.handle
        self.switch.handle = lambda packet: numbers.append(protocol.decode(packet)[0]['sequence_id']) or handle(packet)
        with mock.patch('random.randrange', return_value=997) as randrange:
            self.run_smrt('loop')
        randrange.assert_called_once_with(1000)
        self.assertEqual(numbers[:4], [998, 999, 0, 1])

    def test_debug_output_hides_the_login(self):
        secrets = {'SMRT_NEW_PASSWORD': 'new_secret'}
        self.switch.login = [(st.USERNAME, b'chief\0'), (st.PASSWORD, b'old_secret\0')]
        with self.assertLogs(level=logging.DEBUG) as logs, mock.patch.dict(os.environ, secrets):
            self.run_smrt('-u', 'chief', 'passwd', password='old_secret')
            self.run_smrt('-u', 'chief', 'backup', self.path('config'), password='new_secret')
        output = '\n'.join(logs.output)
        self.assertIn("(514, '(hidden)')", output)
        self.assertIn('to 192.168.0.1', output)
        self.assertIn("from switch: {'version': 1", output)
        self.assertIn("(4, 'c0:a8:00:01')", output)
        for secret in (b'old_secret', b'new_secret', b'chief', b'\x23\x89\x23\x89'):
            for form in (secret.hex(), secret.hex(':'), repr(secret)[2:-1]):
                self.assertNotIn(form, output)

    def test_fragments(self):
        """A long answer comes in several packets"""
        many = {vlan: struct.pack('!HII', vlan, 255, 0) + b'x\0' for vlan in range(1, 31)}
        self.switch.rows[st.VLAN] = many
        read = self.switch.read

        def in_parts(header, tlvs):
            error, (values,) = read(header, tlvs)
            return error, [values[:20], values[20:]]
        self.switch.read = in_parts
        self.assertIn('\n30 ', self.run_smrt('vlan'))
