"""The commands of smrt.py: what is written, what is shown, what is refused"""
import getpass
import io
import os
import stat
import sys
from unittest import mock

import protocol
import settings as st
import switch
from helpers import SwitchTest


class ReadingTest(SwitchTest):
    def test_info(self):
        output = self.run_smrt('info')
        for line in ('model      TL-SG108E', 'ip         192.168.0.1', 'dhcp       off', 'mac        02:02'):
            self.assertIn(line, output)
        self.assertNotIn('auto_save', output)
        self.switch.system[st.AUTO_SAVE] = b'\1'
        self.assertIn('auto_save  on', self.run_smrt('info'))

    def test_incomplete_info(self):
        self.assertEqual(switch.parse_info([(st.IP, b'\1\2'), (st.DHCP, b'')]), {})

    def test_reading_changes_nothing(self):
        for command in ('info check scan ports stats lag igmp mirror loop vlan-mode vlan pvid port-vlan '
                        'qos bandwidth storm ip hostname').split():
            with self.subTest(command):
                self.assertNotIn('note:', self.run_smrt(command))
        self.assertEqual(self.switch.writes, [])

    def test_check(self):
        output = self.run_smrt('check')
        self.assertIn('hardware: TL-SG108E 1.0\nfirmware: 1.1.2', output)
        self.assertIn('17152 loop_prev          ok    00\n', output)
        self.assertIn('0 problem(s)', output)
        self.run_smrt('vlan-mode', '8021q')
        self.assertIn('0 problem(s)', self.run_smrt('check'))

    def test_check_finds_other_layouts(self):
        self.switch.silent = {st.IGMP_SUPPRESSION}  # like a TL-SG108E v1
        self.assertIn('igmp_suppression   n/a ', self.run_smrt('check'))
        self.switch.silent = {st.IGMP}
        self.assertIn('igmp_snooping      FAIL  setting 4352: no reply', self.run_smrt('check'))
        self.switch.rows[st.STORM][1] = bytes(7)
        self.switch.rows[st.PORT_VLAN][1] = bytes(6)
        self.switch.rows[st.VLAN][1] = bytes(st.VLAN_HEAD)
        self.switch.rows[st.LOOP] = {}
        self.assertIn('5 problem(s)', self.run_smrt('check'))

    def test_get(self):
        self.assertEqual(self.run_smrt('get', 'mtu_vlan'), "(8192, 'mtu_vlan', '00:01')\n")
        self.assertEqual(self.run_smrt('get', '-H', '8192'), 'MTU VLAN [8192]: off\n')
        self.switch.rows[4355] = {0: b'\x2a'}
        self.assertEqual(self.run_smrt('get', '4355'), "(4355, 'unknown', '2a')\n")
        self.fails('error 1 (request not supported)', 'get', '4356')

    def test_get_never_triggers_an_action(self):
        for setting in ('773', '774', '1280', '1536', '2304', 'reboot', 'password', '70000', '0'):
            self.switch.asked.clear()
            self.fails('is not queried', 'get', setting)
            self.assertEqual(set(self.switch.asked), {st.TOKEN})
        self.fails('unknown setting. Known: type hostname', 'get', 'nonsense')

    def test_reads_are_repeated(self):
        self.switch.lose_once = {st.LOOP}
        self.assertIn('loop prevention off', self.run_smrt('loop'))
        self.switch.silent = {st.LOOP}
        self.fails('setting 17152: no reply from switch 02:02:02:02:02:02\n', 'loop')

    def test_refused_read(self):
        self.switch.refuse = {st.LOOP: 7}
        self.fails('refused to read setting 17152: error 7 (wrong user name', 'loop')


class ScanTest(SwitchTest):
    def test_quick(self):
        self.switch.rows[4355] = {0: b'\x2a'}
        self.switch.rows[st.IGMP_GROUPS] = {}
        output = self.run_smrt('scan')
        self.assertIn('65 numbers, silent ones are asked 3 times, at most 2 minutes', output)
        self.assertIn(' 4355 0x1103 *** unknown ***    2a\n', output)
        self.assertIn(' 4353 0x1101 igmp_groups        (empty)\n', output)
        self.assertNotIn('\r', output)  # no status line in a file
        self.assertRegex(output, r'\n20 numbers answered, 45 refused: 1 \(1\), .* 0 silent. Unknown: 4355\n')

    def test_settings_that_come_along(self):
        read = self.switch.read

        def with_maximum(header, tlvs):
            error, parts = read(header, tlvs)
            return error, [[(st.VLAN_MAX, b' '), *parts[0]]] if tlvs[0][0] == st.VLAN_MODE else parts
        self.switch.read = with_maximum
        self.assertIn('vlan_enabled       00  also 8707=20\n', self.run_smrt('scan'))
        output = self.run_smrt('scan', '-H')
        self.assertIn('802.1Q VLAN [8704]: off\n802.1Q VLANs, maximum [8707]: 32\n', output)
        self.switch.rows[st.VLAN_MAX] = {0: b' '}
        self.assertEqual(self.run_smrt('scan', '-H').count('[8707]'), 1)  # every setting once

    def test_human(self):
        self.switch.rows[4355] = {0: b'\x2a'}
        output = self.run_smrt('scan', '--human')
        self.assertNotIn('0x', output)
        self.assertIn('*** unknown *** [4355]: raw 2a\n', output)
        self.assertIn('IGMP groups [4353]: no entries\n', output)

    def test_all_asks_for_no_action(self):
        self.assertIn('911 numbers, silent ones are asked 2 times, at most 16 minutes', self.run_smrt('scan', '--all'))
        self.assertEqual({n for n in self.switch.asked if n >> 8 in (2, 3, 5, 6, 9)}, {st.TOKEN})
        self.assertGreater(len(set(self.switch.asked)), 900)

    def test_refuses_actions(self):
        with self.assertRaises(switch.SwitchError):
            list(switch.Switch(mock.Mock(), 'a', 'b').scan([st.REBOOT], 1, print))

    def test_lost_answers(self):
        self.switch.lose_once = {st.VLAN_MODE, st.RATE_IN}
        output = self.run_smrt('scan')
        self.assertIn(' 8704 0x2200', output)
        self.assertIn('12544 0x3100', output)
        self.assertIn('0 silent', output)

    def test_silent_numbers_are_asked_again(self):
        requests = []
        handle = self.switch.handle
        self.switch.silent = {4356}
        self.switch.handle = lambda packet: requests.extend(n for n, _ in protocol.decode(packet)[1]) or handle(packet)
        self.assertIn(' refused: ', self.run_smrt('scan'))
        self.assertEqual(requests.count(4356), 3)
        self.assertEqual(requests.count(4355), 1)

    def test_nothing_refused(self):
        self.switch.silent = {n for n in st.SCAN_QUICK if n not in self.switch.rows}
        self.assertIn('\n19 numbers answered, 0 refused, 46 silent. Unknown: none\n', self.run_smrt('scan'))

    def test_switch_stops_answering(self):
        self.switch.silent = {*range(4097, 4352), *range(4353, 70000)}
        self.assertNotIn('stopped', self.run_smrt('scan'))
        self.switch.silent.add(st.PORT)
        self.fails('stopped answering, last answer: number 4352', 'scan')
        self.switch.silent |= {*range(1, 4352)} - {st.TOKEN, st.USERNAME, st.PASSWORD}
        self.fails('last answer: number none', 'scan')

    def test_progress(self):
        terminal = io.StringIO()
        terminal.isatty = lambda: True
        with mock.patch('contextlib.redirect_stderr', lambda _: mock.patch.object(sys, 'stderr', terminal)):
            self.run_smrt('scan')
        self.assertIn('\rpass 1 of 3: 65 of 65 ', terminal.getvalue())
        self.assertIn('\r' + ' ' * 40 + '\r\rpass', terminal.getvalue())  # cleared before a line is printed
        self.assertTrue(terminal.getvalue().endswith('\r' + ' ' * 40 + '\r'))


class PortTest(SwitchTest):
    def test_ports(self):
        self.assertIn('1     on     auto   1000full  off   off       -\n', self.run_smrt('ports'))
        self.switch.rows[st.PORT][2] = bytes([2, 0, 1, 9, 0, 1, 1])
        self.assertIn('2     off    9      down      on    on        1\n', self.run_smrt('ports'))

    def test_change(self):
        output = self.run_smrt('port', '2,7-8', '--state', 'off', '--speed', '1000full', '--flow', 'on')
        self.assertIn('2     off    1000full  1000full  on    on        2\n', output)
        self.assertEqual(self.written(), ['02000006000100', '07000006000100', '08000006000100'])
        self.run_smrt('port', '2', '--state', 'on')  # keeps the rest
        self.assertEqual(self.written(), ['02010006000100'])
        self.run_smrt('port', '2', '--speed', '10half', '--flow', 'off')
        self.assertEqual(self.written(), ['02010002000000'])

    def test_refused(self):
        self.fails('nothing to change', 'port', '2')
        self.fails('invalid port(s) [9], this switch has 1-8', 'port', '8,9', '--state', 'on')
        self.fails('invalid port(s) [0]', 'port', '0', '--state', 'on')
        self.fails('port 2: flow control needs', 'port', '2', '--speed', '100full', '--flow', 'on')
        self.wrong_usage('invalid choice', 'port', '2', '--speed', '20')

    def test_lag(self):
        self.assertIn('2    6,7\n', self.run_smrt('lag', '2', '--ports', '6,7'))
        self.assertEqual(self.row(st.LAG, 2), '0200000060')
        self.run_smrt('lag', '2', '--delete')
        self.assertEqual(self.row(st.LAG, 2), '0200000000')
        self.run_smrt('lag', '1', '--ports', '1-4')

    def test_lag_refused(self):
        self.fails('two to four ports', 'lag', '1', '--ports', '1')
        self.fails('two to four ports', 'lag', '1', '--ports', '1-5')
        self.fails('this switch has the LAGs 1, 2', 'lag', '3', '--ports', '1,2')
        self.fails('either --ports or --delete', 'lag', '1')
        self.fails('either --ports or --delete', 'lag', '1', '--ports', '1,2', '--delete')
        self.fails('number of the group is missing', 'lag', '--ports', '1,2')
        self.fails('number of the group is missing', 'lag', '--delete')
        # a mistyped range must not delete the group
        self.wrong_usage("invalid port list: '5-3'", 'lag', '1', '--ports', '5-3')

    def test_port_lists(self):
        for text in ('', 'a', '1,', '1--2', '-1', '1-', '1,,2', '\u00b2'):
            with self.subTest(text):
                self.wrong_usage('invalid port list', 'cable', '--', text)

    def test_igmp(self):
        self.assertEqual(self.run_smrt('igmp'), 'igmp snooping off\n')
        self.switch.rows[st.IGMP_GROUPS] = {0: bytes.fromhex('e00000fb000100000005')}
        output = self.run_smrt('igmp', 'on')
        self.assertIn('snooping on\nIGMP groups [4353]: 224.0.0.251 in VLAN 1: ports 1,3\n', output)
        self.run_smrt('igmp', '--suppression', 'on')
        self.assertEqual((self.row(st.IGMP), self.row(st.IGMP_SUPPRESSION)), ('01', '01'))
        self.run_smrt('igmp', 'off')
        self.assertEqual(self.row(st.IGMP), '00')


class MonitoringTest(SwitchTest):
    def test_stats(self):
        """Large counters were negative (issue 5 of philippechataignon/smrt)"""
        self.assertIn('8     on     1000full  10       0       4000000000  0\n', self.run_smrt('stats'))

    def test_mirror(self):
        output = self.run_smrt('mirror', '--to', '8', '--ingress', '1,2', '--egress', '1')
        self.assertIn('mirror to port 8, ingress of 1,2, egress of 1\n', output)
        self.assertEqual(self.row(st.MIRROR), '01080000000300000001')
        self.assertIn('mirror off', self.run_smrt('mirror', '--off'))
        self.assertEqual(self.row(st.MIRROR), '00' * 10)
        self.assertIn('egress of 3', self.run_smrt('mirror', '--to', '8', '--egress', '3'))

    def test_mirror_refused(self):
        self.fails('name the destination port', 'mirror', '--ingress', '1')
        self.fails('name the destination port', 'mirror', '--egress', '1')
        self.fails('name the mirrored ports', 'mirror', '--to', '8')
        self.fails('cannot be mirrored itself', 'mirror', '--to', '8', '--ingress', '7-8')
        self.fails('cannot be mirrored itself', 'mirror', '--to', '8', '--ingress', '1', '--egress', '8')
        self.fails('invalid port(s) [9]', 'mirror', '--to', '9', '--ingress', '1')
        for option in ('--to', '--ingress', '--egress'):
            self.fails('--off excludes', 'mirror', '--off', option, '1')

    def test_cable(self):
        output = self.run_smrt('cable', '3,4')
        self.assertIn('3     open   12      03:02:00:00:00:0c\n4     open   12', output)
        self.assertNotIn('note:', output)
        self.switch.cable = lambda request: [request[:1] + b'\x2a\0\0\1\0']
        self.assertIn('unknown (42)  256', self.run_smrt('cable', '3'))
        self.switch.cable = lambda request: [request[:1] + b'\1\5']
        self.assertIn('normal  5 ', self.run_smrt('cable', '3'))

    def test_cable_without_result(self):
        for answer, shown in (([], '-'), ([b'\4\1\0\0\0\1'], '04:01:00:00:00:01'), ([b'\3\1'], '03:01')):
            self.switch.cable = lambda request, values=answer: values
            output = self.run_smrt('cable', '3', code=1)
            self.assertIn(f'3     ?      ?       {shown}\n', output)
            self.assertIn('no readable test result', output)

    def test_loop(self):
        self.assertIn('loop prevention on', self.run_smrt('loop', 'on'))
        self.assertIn('loop prevention off', self.run_smrt('loop', 'off'))
        self.wrong_usage('use on or off', 'loop', 'maybe')


class VlanTest(SwitchTest):
    def test_modes(self):
        self.assertEqual(self.run_smrt('vlan-mode'), 'vlan mode port\n')
        steps = [('mtu', '--uplink', '3'), ('8021q',), ('port',), ('off',), ('8021q',), ('off',),
                 ('mtu', '--uplink', '1'), ('mtu', '--uplink', '2'), ('off',)]
        for mode, *options in steps:
            with self.subTest(mode=mode):
                uplink = f', uplink port {options[1]}' if options else ''
                self.assertIn(f'vlan mode {mode}{uplink}\n', self.run_smrt('vlan-mode', mode, *options))
        self.assertEqual(self.written(), ['0103', '01', '01', '00', '01', '00', '0101', '0102', '0001'])
        self.run_smrt('vlan-mode', 'off')  # nothing to do
        self.assertEqual(self.written(), [])

    def test_mode_refused(self):
        self.fails('needs --uplink', 'vlan-mode', 'mtu')
        self.fails('invalid port(s) [9]', 'vlan-mode', 'mtu', '--uplink', '9')
        self.fails('--uplink belongs to mode mtu', 'vlan-mode', '--uplink', '1')

    def test_old_mode_stays(self):
        self.switch.change_mode = lambda number, value: self.switch.rows[number].update({0: value})
        self.assertIn('now reports VLAN mode 8021q', self.run_smrt('vlan-mode', '8021q') and
                      self.run_smrt('vlan-mode', 'port', code=1))

    def test_create_change_delete(self):
        self.run_smrt('vlan-mode', '8021q')
        output = self.run_smrt('vlan', '--vlan', '300', '--vlan_name', 'IoT', '--vlan_member', '1,5,6',
                               '--vlan_tagged', '1', '--vlan_pvid', '5,6')
        self.assertIn('802.1Q VLAN on\n', output)
        self.assertIn('1     Default  1,2,3,4,5,6,7,8  -\n300   IoT      5,6              1\n', output)
        self.assertIn('5=300  6=300  7=1', output)
        self.assertEqual(self.row(st.VLAN, 300), '012c0000003100000001496f5400')
        self.run_smrt('vlan', '--vlan', '300', '--member', '1,5')  # keeps name and tag
        self.assertEqual(self.row(st.VLAN, 300), '012c0000001100000001496f5400')
        self.run_smrt('vlan', '--vlan', '300', '--member', '5')    # the tagged port leaves
        self.assertEqual(self.row(st.VLAN, 300), '012c0000001000000000496f5400')
        self.run_smrt('vlan', '--vlan', '300', '--tagged', '7,8', '--name', 'x')  # become members
        self.assertEqual(self.row(st.VLAN, 300), '012c000000d0000000c07800')
        self.run_smrt('vlan', '--vlan', '300', '--tagged', 'none')
        self.assertEqual(self.row(st.VLAN, 300), '012c000000d0000000007800')
        self.run_smrt('vlan', '--vlan', '300', '--delete')
        self.assertEqual(list(self.switch.rows[st.VLAN]), [1])

    def test_pvid_only(self):
        self.run_smrt('vlan-mode', '8021q')
        self.run_smrt('vlan', '--vlan', '4094', '--member', '3')
        self.run_smrt('vlan', '--vlan', '4094', '--pvid', '3')
        self.assertEqual(self.row(st.PVID, 3), '030ffe')
        self.assertIn('3=4094', self.run_smrt('pvid'))

    def test_vlan_1_can_be_renamed(self):
        self.run_smrt('vlan-mode', '8021q')
        self.run_smrt('vlan', '--vlan', '1', '--name', 'home')
        self.assertEqual(self.row(st.VLAN, 1), '0001000000ff00000000686f6d6500')

    def test_refused(self):
        for options in (['--member', '1'], ['--pvid', '1'], ['--delete']):
            self.fails('needs VLAN mode 8021q, current mode is port', 'vlan', '--vlan', '20', *options)
        self.run_smrt('vlan-mode', '8021q')
        for options in (['--member', '1'], ['--tagged', '1'], ['--name', 'x'], ['--pvid', '1'], ['--delete']):
            self.fails('--vlan ID is missing', 'vlan', *options)
        for options in (['--member', '1'], ['--pvid', '1']):
            self.fails('--delete excludes', 'vlan', '--vlan', '1', '--delete', *options)
        for number in ('0', '4095'):
            self.fails('VLAN id must be 1-4094', 'vlan', '--vlan', number, '--member', '1')
        self.fails('VLAN 1 cannot be deleted', 'vlan', '--vlan', '1', '--delete')
        self.fails('there is no VLAN 20', 'vlan', '--vlan', '20', '--delete')
        self.fails('there is no VLAN 20', 'vlan', '--vlan', '20', '--pvid', '1')
        self.fails('invalid port(s) (none)', 'vlan', '--vlan', '20', '--name', 'empty')
        self.wrong_usage('name: letters', 'vlan', '--vlan', '20', '--name', 'a b')

    def test_unexpected_entry(self):
        self.switch.rows[st.VLAN][1] = b'\0\1'
        self.fails('unexpected VLAN entry 00:01', 'vlan')
        self.switch.rows[st.VLAN][1] = bytes.fromhex('0001000000ff00000000')  # without a name
        self.assertIn('\n1     -  ', self.run_smrt('vlan'))

    def test_not_kept(self):
        self.run_smrt('vlan-mode', '8021q')
        self.run_smrt('vlan', '--vlan', '20', '--member', '1')
        self.switch.forget = {st.VLAN}
        self.assertIn('but reports Vlan(members=[1]', self.run_smrt('vlan', '--vlan', '20', '--member', '2', code=1))
        self.assertIn('VLAN 20 still exists', self.run_smrt('vlan', '--vlan', '20', '--delete', code=1))

    def test_port_vlan(self):
        self.assertIn('port based VLAN on\nvlan  ports\n1     1,2,3,4,5,6,7,8\n2     6,7\n',
                      self.run_smrt('port-vlan', '2', '--ports', '6,7'))
        self.assertEqual(self.row(st.PORT_VLAN, 2), '0200000060')
        self.assertNotIn('\n2 ', self.run_smrt('port-vlan', '2', '--delete'))
        self.run_smrt('port-vlan', '8', '--ports', '1')
        self.fails('id must be 2-8', 'port-vlan', '1', '--ports', '1')
        self.fails('id must be 2-8', 'port-vlan', '9', '--ports', '1')
        self.fails('invalid port(s) [9]', 'port-vlan', '2', '--ports', '9')
        self.run_smrt('vlan-mode', '8021q')
        self.assertEqual(self.run_smrt('port-vlan'), 'port based VLAN off\nvlan  ports\n')
        self.fails('needs VLAN mode port', 'port-vlan', '2', '--ports', '1')


class QosTest(SwitchTest):
    def test_priority(self):
        output = self.run_smrt('qos', '--mode', 'port', '--ports', '3', '--priority', '4')
        self.assertIn('qos mode port\npriority (1 = lowest): 1=1  2=1  3=4  4=1', output)
        self.assertEqual(self.row(st.QOS_PRIORITY, 3), '0303')
        # one request with every port, like the vendor utility
        self.assertEqual([n for n, _ in self.switch.writes].count(st.QOS_PRIORITY), 8)
        self.run_smrt('qos', '--ports', '4', '--priority', '1')
        self.assertEqual(self.row(st.QOS_PRIORITY, 3), '0303')

    def test_mode(self):
        self.assertIn('qos mode 8021p', self.run_smrt('qos', '--mode', '8021p'))
        self.assertIn('may ignore port priorities', self.run_smrt('qos', '--ports', '3', '--priority', '2'))
        self.switch.rows[st.QOS_MODE][0] = b'\x09'
        self.assertIn('qos mode 9', self.run_smrt('qos'))

    def test_refused(self):
        self.fails('belong together', 'qos', '--ports', '3')
        self.fails('belong together', 'qos', '--priority', '3')
        self.switch.forget = {st.QOS_PRIORITY}
        output = self.run_smrt('qos', '--ports', '3', '--priority', '2', code=1)
        self.assertIn('but reports the priorities {1: 1', output)

    def test_bandwidth(self):
        output = self.run_smrt('bandwidth', '3', '--ingress', '1000', '--egress', '64')
        self.assertIn('rate 1000 is rounded to 960 kbit/s', output)
        self.assertNotIn('rate 64', output)
        self.assertIn('3     960             64\n', output)
        self.assertEqual(self.written(), ['0301000003c0', '030100000040'])
        self.run_smrt('bandwidth', '3', '--ingress', '0')
        self.assertEqual(self.written(), ['030000000000'])
        self.assertIn('3     -               64\n4     64 ', self.run_smrt('bandwidth', '4', '--ingress', '1'))
        self.assertEqual(self.written(), ['040100000040'])
        self.run_smrt('bandwidth', '4', '--ingress', '1000000')

    def test_bandwidth_refused(self):
        self.fails('name ports and', 'bandwidth', '3')
        self.fails('name ports and', 'bandwidth', '--egress', '64')
        for rate in ('1000001', '-1'):
            self.fails('rate must be 0-1000000', 'bandwidth', '3', f'--egress={rate}')

    def test_bandwidth_and_flow_control(self):
        self.run_smrt('port', '3', '--flow', 'on')
        self.assertIn('disable flow control', self.run_smrt('bandwidth', '3', '--egress', '64'))
        self.assertNotIn('disable flow control', self.run_smrt('bandwidth', '4', '--egress', '64'))
        self.assertNotIn('disable flow control', self.run_smrt('bandwidth', '3', '--ingress', '64'))

    def test_storm(self):
        self.assertIn('4     640     unicast,broadcast\n',
                      self.run_smrt('storm', '4', '--types', 'broadcast', 'unicast', '--rate', '640'))
        self.assertEqual(self.written(), ['040101000100000280'])
        self.run_smrt('storm', '4', '--off')
        self.assertEqual(self.written(), ['040000000000000000'])
        self.switch.rows[st.STORM][4] = bytes.fromhex('040000000000000280')  # a limit for nothing
        self.assertIn('4     -       -\n', self.run_smrt('storm'))

    def test_storm_refused(self):
        self.fails('needs --rate', 'storm', '4', '--types', 'broadcast')
        self.fails('either --types with --rate, or --off', 'storm', '4')
        self.fails('either --types with --rate, or --off', 'storm', '4', '--types', 'broadcast', '--off')
        self.fails('either --types with --rate, or --off', 'storm', '4', '--off', '--rate', '64')
        self.fails('the ports are missing', 'storm', '--off')
        self.fails('the ports are missing', 'storm', '--rate', '64')

    def test_one_limiter_per_port(self):
        """The switch would silently drop the other limit"""
        self.run_smrt('bandwidth', '3', '--ingress', '64')
        self.run_smrt('bandwidth', '5', '--egress', '64')
        self.fails('exclude each other', 'storm', '3-4', '--types', 'broadcast', '--rate', '64')
        self.run_smrt('storm', '3', '--off')
        self.run_smrt('storm', '4,5', '--types', 'broadcast', '--rate', '64')
        self.fails('exclude each other', 'bandwidth', '3-4', '--ingress', '64')
        self.run_smrt('bandwidth', '4', '--ingress', '0', '--egress', '64')


class SystemTest(SwitchTest):
    def test_hostname(self):
        self.assertIn('name       cellar\n', self.run_smrt('hostname', 'cellar'))
        # the switch only accepts the whole group
        self.assertEqual([number for number, _ in self.switch.writes],
                         [st.HOSTNAME, st.DHCP, st.IP, st.MASK, st.GATEWAY])
        self.assertEqual(self.switch.system[st.IP], bytes([192, 168, 0, 1]))
        self.assertEqual([code for code, _ in self.socket.sent].count(protocol.DISCOVERY), 3)  # no search
        self.wrong_usage('1-32 letters', 'hostname', 'a b')
        self.wrong_usage('1-32 letters', 'hostname', 'a' * 33)
        del self.switch.system[st.GATEWAY]
        self.fails('does not report: gateway', 'hostname', 'cellar')

    def test_address(self):
        output = self.run_smrt('--save', 'ip', '--address', '192.168.0.9')
        self.assertIn('ip         192.168.0.9\n', output)
        self.assertNotIn('note:', output)
        # follows the switch to the new address
        self.assertEqual(self.socket.targets(protocol.SET), {'192.168.0.1', '192.168.0.9'})
        self.assertEqual(self.switch.actions, [(st.SAVE, b'')])

    def test_address_in_another_network(self):
        output = self.run_smrt('ip', '--address', '10.0.0.2', '--mask', '255.0.0.0', '--gateway', '10.0.0.1')
        self.assertIn('note: requests are broadcast from now on', output)
        output = self.run_smrt('-b', 'ip', '--address', '10.0.0.3')
        self.assertNotIn('requests are broadcast', output)

    def test_gateway(self):
        self.fails('gateway 10.9.0.1 is not in the network 192.168.0.0/24', 'ip', '--gateway', '10.9.0.1')
        self.run_smrt('ip', '--gateway', '0.0.0.0')
        self.fails('invalid mask', 'ip', '--mask', '255.0.255.0')
        self.wrong_usage('invalid address', 'ip', '--address', '1.2.3')

    def test_dhcp(self):
        self.fails('exclude each other', 'ip', '--dhcp', 'on', '--address', '192.168.0.9')
        self.run_smrt('ip', '--dhcp', 'on')
        self.assertEqual(self.switch.system[st.DHCP], b'\1')
        self.run_smrt('ip', '--address', '192.168.0.9')  # a fixed address turns it off
        self.assertEqual(self.switch.system[st.DHCP], b'\0')

    def test_slow_move(self):
        discover, count = self.switch.discover, []

        def slow(header, tlvs):
            count.append(1)
            error, parts = discover(header, tlvs)
            moved = dict(parts[0])
            return error, [list({**moved, st.IP: bytes([192, 168, 0, 1])}.items())] if len(count) < 5 else parts
        self.switch.discover = slow
        with mock.patch('time.sleep') as sleep:
            self.assertIn('ip         192.168.0.9\n', self.run_smrt('-b', 'ip', '--address', '192.168.0.9'))
        sleep.assert_called_with(1)
        self.switch.forget = {st.IP}
        self.assertIn('did not report its new address', self.run_smrt('ip', '--address', '192.168.0.10', code=1))

    def test_password(self):
        with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD='new_1'):
            self.assertIn('login with it works', self.run_smrt('passwd'))
        self.assertEqual(self.switch.login, [(st.USERNAME, b'admin\0'), (st.PASSWORD, b'new_1\0')])
        # the order of a real packet (rgl/ansible-collection-tp-link-easy-smart-switch)
        self.assertEqual([number for number, _ in self.switch.writes], [st.PASSWORD, st.NEW_USERNAME, st.NEW_PASSWORD])
        with mock.patch.object(getpass, 'getpass', return_value='new_2'):
            self.run_smrt('passwd', '--new-username', 'chief', password='new_1')
        self.assertEqual(self.switch.login, [(st.USERNAME, b'chief\0'), (st.PASSWORD, b'new_2\0')])

    def test_password_refused(self):
        with mock.patch.object(getpass, 'getpass', side_effect=['new_1', 'new_2']):
            self.fails('the passwords differ', 'passwd')
        for password in ('a' * 17, 'a b', '\u00e4'):
            with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD=password):
                self.fails('1-16 characters', 'passwd')
        self.switch.forget = {st.NEW_PASSWORD}
        with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD='new_1'):
            self.assertIn('the new login does not work', self.run_smrt('passwd', code=1))

    def test_save(self):
        self.assertIn('note: make changes permanent', self.run_smrt('loop', 'on'))
        self.assertNotIn('note:', self.run_smrt('--save', 'loop', 'on'))
        self.assertEqual(self.switch.actions, [(st.SAVE, b'')])
        self.run_smrt('--save', 'loop')  # nothing changed, nothing to save
        self.assertEqual(len(self.switch.actions), 1)
        self.assertIn('save request accepted', self.run_smrt('save'))

    def test_save_as_query(self):
        """The way of the original smrt, if the other one does not work"""
        self.switch.write = mock.Mock(side_effect=self.switch.write)
        self.switch.refuse = {st.SAVE: 1}
        self.assertIn('not saved: error 1', self.run_smrt('save', code=1))
        read = self.switch.read
        self.switch.read = lambda header, tlvs: (0, [[]]) if tlvs[0][0] == st.SAVE else read(header, tlvs)
        self.assertIn('trying it as a query\nsave request accepted', self.run_smrt('save'))

    def test_reboot(self):
        self.assertEqual(self.run_smrt('reboot'), 'reboot requested\n')
        self.assertEqual(self.switch.actions, [(st.REBOOT, b'\1')])
        self.switch.silent = {st.REBOOT}
        self.assertIn('no reply, which is normal', self.run_smrt('reboot'))

    def test_backup(self):
        path = self.path('config')
        self.assertIn('1500 bytes written', self.run_smrt('backup', path))
        with open(path, 'rb') as file:
            self.assertEqual(file.read(), b''.join(self.switch.config_file))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.fails('File exists', 'backup', path)

    def test_backup_refused(self):
        parts, self.switch.config_file = self.switch.config_file, [b'']
        self.fails('sent no configuration file', 'backup', self.path('config'))
        self.switch.config_file = parts
        write = self.switch.write

        def changing(header, tlvs):
            self.switch.config_file = [*self.switch.config_file[:-1], bytes([header['sequence_id'] % 256])]
            return write(header, tlvs)
        self.switch.write = changing
        self.fails('could not download the configuration file', 'backup', self.path('config'))

    def test_backup_retries(self):
        """Lost packets, like on a TL-SG108E v1, do not fail the download"""
        self.switch.lose_once = {st.CONFIG_FILE}   # the first download gets no reply
        self.assertIn('1500 bytes written', self.run_smrt('backup', self.path('config')))

    def test_backup_prefers_the_complete_file(self):
        """A short download that repeats must not hide the complete, longer one"""
        full, calls = self.switch.config_file, []
        write = self.switch.write

        def mixed(header, tlvs):
            if tlvs[2:] == [(st.CONFIG_FILE, b'')]:
                calls.append(1)
                self.switch.config_file = [b'short'] if len(calls) <= 2 else full  # first two rounds lose a packet
            return write(header, tlvs)
        self.switch.write = mixed
        path = self.path('config')
        self.run_smrt('backup', path)
        with open(path, 'rb') as file:
            self.assertEqual(file.read(), b''.join(full))


class SafetyTest(SwitchTest):
    CHANGES = (
        ['port', '2', '--state', 'off'], ['lag', '1', '--ports', '1,2'], ['igmp', 'on'], ['loop', 'on'],
        ['mirror', '--to', '8', '--ingress', '1'], ['cable', '2'], ['vlan-mode', 'off'],
        ['port-vlan', '2', '--ports', '3'],
        ['qos', '--ports', '2', '--priority', '2'], ['bandwidth', '2', '--ingress', '64'],
        ['storm', '2', '--types', 'broadcast', '--rate', '64'], ['hostname', 'x'], ['ip', '--address', '192.168.0.9'],
        ['save'], ['reboot'], ['backup', '/nonexistent/file'], ['passwd'])

    def test_dry_run(self):
        with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD='new_secret'):
            for command in self.CHANGES:
                with self.subTest(command=command):
                    output = self.run_smrt('-n', *command, confirm=False)
                    self.assertIn('dry run, would send: type', output)
                    self.assertNotIn('note:', output)
                    self.assertNotIn('password changed', output)
                    self.assertNotIn('requested', output)
                    self.assertNotIn(b'new_secret'.hex(':'), output)
        self.assertEqual(self.switch.writes, [])
        self.assertEqual(self.run_smrt('-n', 'save'), 'dry run, would send: type 2304 value (empty)\n')
        self.assertIn('type 17152 value 01\n', self.run_smrt('-n', 'loop', 'on'))

    def test_dry_run_vlan(self):
        self.run_smrt('vlan-mode', '8021q')
        self.switch.writes.clear()
        output = self.run_smrt('-n', 'vlan', '--vlan', '20', '--member', '1', '--pvid', '1')
        self.assertIn('type 8705 value 00:14:00:00:00:01:00:00:00:00:00\n', output)
        self.assertIn('type 8706 value 01:00:14\n', output)
        self.run_smrt('vlan', '--vlan', '20', '--member', '1')
        self.switch.writes.clear()
        self.run_smrt('-n', 'vlan', '--vlan', '20', '--delete')
        self.assertEqual(self.switch.writes, [])

    def test_confirmation(self):
        risky = [['port', '2', '--state', 'off'], ['cable', '2'], ['vlan-mode', 'off'], ['ip', '--dhcp', 'on'],
                 ['reboot']]
        for command in risky:
            for answer in ({'return_value': ''}, {'return_value': 'n'}, {'side_effect': EOFError}):
                with self.subTest(command=command, **answer), mock.patch('builtins.input', **answer):
                    self.fails('cancelled, nothing changed', *command, confirm=False)
        with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD='x'), mock.patch('builtins.input', return_value='n'):
            self.fails('cancelled', 'passwd', confirm=False)
        with mock.patch('builtins.input', return_value=' Yes ') as ask:
            self.run_smrt('port', '2', '--state', 'off', confirm=False)
            self.run_smrt('port', '2', '--state', 'on', confirm=False)   # harmless
            self.run_smrt('vlan-mode', 'port', confirm=False)            # already active
        self.assertEqual(ask.call_count, 1)
        self.assertIn('Port(s) 2 will be disabled', ask.call_args[0][0])

    def test_unknown_layout_is_not_written(self):
        self.switch.rows[st.STORM][1] = bytes(7)
        self.fails('has 7 bytes per row on this switch, expected 9', 'storm', '4', '--off')
        self.switch.rows[st.LOOP] = {}
        self.fails('does not report setting 17152', 'loop', 'on')

    def test_change_is_not_kept(self):
        self.switch.forget = {st.LOOP, st.PORT}
        self.assertIn('but reports 00 instead of 01', self.run_smrt('loop', 'on', code=1))
        self.assertIn('but reports 02:01:00', self.run_smrt('port', '2', '--state', 'off', code=1))

    def test_removed_row_may_vanish(self):
        self.switch.apply = lambda number, value: self.switch.rows[number].pop(value[0])
        groups = dict(self.switch.rows[st.LAG])
        self.run_smrt('lag', '2', '--delete')
        self.switch.rows[st.LAG] = groups
        self.assertIn('but reports nothing instead of', self.run_smrt('lag', '1', '--ports', '1,2', code=1))

    def test_refused(self):
        self.switch.refuse = {st.LAG: 7405}
        with mock.patch.object(self.switch, 'read', side_effect=self.reading_allowed()):
            self.fails('refused the request: error 7405 (ports have different QoS priorities)',
                       'lag', '1', '--ports', '1,2')
        self.assertEqual(switch.explain(12345), 'error 12345 (unknown)')

    def reading_allowed(self):
        read = self.switch.read

        def function(header, tlvs):
            refuse, self.switch.refuse = self.switch.refuse, {}
            try:
                return read(header, tlvs)
            finally:
                self.switch.refuse = refuse
        return function

    def test_partly_done(self):
        """A change that breaks off still has to be saved or undone"""
        apply = self.switch.apply

        def second_fails(number, value):
            apply(number, value)
            self.switch.refuse = {st.PORT: 4}
        self.switch.apply = second_fails
        with mock.patch.object(self.switch, 'read', side_effect=self.reading_allowed()):
            output = self.run_smrt('port', '2,3', '--state', 'off', code=1)
        self.assertIn('error 4', output)
        self.assertIn('note: make changes permanent', output)

    def test_writes_are_not_repeated(self):
        handle, writes = self.switch.handle, []

        def lossy(packet):
            numbers = {number for number, _ in protocol.decode(packet)[1]}
            if {st.PASSWORD, st.LOOP} <= numbers:
                writes.append(1)
                return []
            return handle(packet)
        self.switch.handle = lossy
        self.assertIn('may have been carried out or not', self.run_smrt('loop', 'on', code=1))
        self.assertEqual(len(writes), 1)

    def test_wrong_login(self):
        output = self.run_smrt('loop', 'on', code=1, password='wrong')
        self.assertIn('warning: login answered with error 7503 (wrong credentials', output)
        self.assertEqual(self.row(st.LOOP), '00')
        self.assertIn('only have ASCII', self.run_smrt('loop', code=1, password='\u00e4'))

    def test_password_sources(self):
        with mock.patch.dict(os.environ, SMRT_PASSWORD='admin'):
            self.assertNotIn('warning', self.run_smrt('loop', password=''))
        with mock.patch.dict(os.environ), mock.patch.object(getpass, 'getpass', return_value='admin'):
            os.environ.pop('SMRT_PASSWORD', None)
            self.assertNotIn('warning', self.run_smrt('loop', password=''))

    def test_interrupted(self):
        self.switch.read = mock.Mock(side_effect=KeyboardInterrupt)
        self.assertIn('interrupted', self.run_smrt('loop', code=130))
        self.assertTrue(self.socket.closed)

    def test_arguments(self):
        self.wrong_usage('invalid MAC address', '-s', '02:02', 'info')
        self.wrong_usage('unknown log level', '-l', 'nonsense', 'info')
        self.wrong_usage('required: command')
