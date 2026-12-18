import unittest

import describe
import settings as st
from fake_switch import FakeSwitch


class DescribeTest(unittest.TestCase):
    def text(self, number, *values):
        return describe.lines(number, [bytes.fromhex(value) for value in values])

    def test_values(self):
        for number, value, expected in (
                (st.HOSTNAME, '544c00ff', 'TL'), (st.MAC, '14cc20babb2a', '14:cc:20:ba:bb:2a'),
                (st.IP, 'c0a82a04', '192.168.42.4'), (st.DHCP, '01', 'on'), (st.VLAN_MAX, '20', '32'),
                (st.QOS_MODE, '00', 'by port'), (st.QOS_MODE, '01', 'by 802.1p tag'),
                (st.QOS_MODE, '02', 'by DSCP and 802.1p tag'), (st.MTU_VLAN, '0001', 'off'),
                (st.MTU_VLAN, '0103', 'on, uplink port 3'), (st.MIRROR, '00' * 10, 'off'),
                (st.MIRROR, '01080000000300000001', 'to port 8: ingress of 1-2, egress of 1'),
                (st.LAG, '0200000060', 'LAG 2: ports 6-7'), (st.PORT_VLAN, '0200000000', 'VLAN 2: ports none'),
                (st.IGMP_GROUPS, 'e00000fb000100000005' + 'e00000fc006300000080',
                 '224.0.0.251 in VLAN 1: ports 1,3; 224.0.0.252 in VLAN 99: ports 8')):
            with self.subTest(expected):
                self.assertEqual(self.text(number, value)[0], f'{describe.LABELS[number]} [{number}]: {expected}')

    def test_port_values(self):
        for number, value, expected in (
                (st.PORT, '01010001060000', 'port 1: on, speed auto, link 1000full, flow control off'),
                (st.PORT, '02000206000100', 'port 2: off, speed 1000full, link down, flow control on, LAG 2'),
                (st.PVID, '050063', 'port 5: VLAN 99'), (st.QOS_PRIORITY, '0303', 'port 3: 4 (highest)'),
                (st.QOS_PRIORITY, '0300', 'port 3: 1 (lowest)'), (st.QOS_PRIORITY, '0301', 'port 3: 2'),
                (st.QOS_PRIORITY, '0302', 'port 3: 3'),
                (st.STATS, '080100' + '00' * 16, 'port 8: nothing sent or received'),
                (st.RATE_IN, '030100000400', 'port 3: 1024 kbit/s'),
                (st.STORM, '040101000100000280', 'port 4: unicast, broadcast limited to 640 kbit/s'),
                (st.STORM, '040001000100000000', 'port 4: off'), (st.STORM, '040000000000000280', 'port 4: off'),
                (st.STATS, '080106000073a900000000000074ec0000028e',
                 'port 8: sent 29609 good, 0 bad; received 29932 good, 654 bad (2.1 %)'),
                (st.STATS, '0801060000000000000001' + '00' * 8, 'port 8: sent 0 good, 1 bad; received 0 good, 0 bad'),
                (st.CABLE, '03020000000c', 'port 3: open, 12 m')):
            with self.subTest(expected):
                self.assertEqual(self.text(number, value)[0], f'{describe.LABELS[number]} [{number}]: {expected}')

    def test_grouping(self):
        self.assertEqual(self.text(st.RATE_OUT, *(f'0{port}0000000000' for port in (1, 2, 3, 5)), '040100000040'),
                         ['Egress limit [12545]:', '    port 1-3,5: unlimited', '    port 4: 64 kbit/s'])
        self.assertEqual(self.text(st.VLAN, '0001000000ff0000000044656661756c7400',
                                   '0063000000c0000000c0564c414e393900'),
                         ['802.1Q VLANs [8705]:', '    VLAN 1 "Default": untagged 1-8, tagged none',
                          '    VLAN 99 "VLAN99": untagged none, tagged 7-8'])
        self.assertEqual(self.text(st.VLAN, ''), ['802.1Q VLANs [8705]: no entries'])

    def test_unexpected_values_stay_raw(self):
        for number, value in ((st.STORM, '0102'), (st.LOOP, '07'), (st.LOOP, '0101'), (st.PORT, '01010009060000'),
                              (st.QOS_MODE, '05'), (st.IP, 'c0a82a'), (st.IGMP_GROUPS, 'e00000'),
                              (st.FLASH_TYPE, '0000'), (st.VLAN, '0001'), (4355, '2a')):
            with self.subTest(number=number, value=value):
                self.assertTrue(self.text(number, value)[0].endswith('raw ' + bytes.fromhex(value).hex(':')))
        self.assertEqual(self.text(4355, '2a'), ['*** unknown *** [4355]: raw 2a'])

    def test_secrets(self):
        for number in (st.USERNAME, st.PASSWORD, st.NEW_PASSWORD, st.CONFIG_FILE):
            self.assertEqual(self.text(number, '6100'), [f'{st.NAMES[number]} [{number}]: (hidden)'])

    def test_every_layout_has_a_text(self):
        switch = FakeSwitch()
        for number in [*st.LAYOUT, st.VLAN]:
            self.assertIn(number, describe.LABELS)
            for value in switch.rows[number].values():
                self.assertIsNotNone(describe.format_value(number, value), number)

    def test_reply(self):
        tlvs = [(st.DHCP, b'\0'), (st.IP, b'\1\2\3\4'), (st.DHCP, b'\1')]
        self.assertEqual(describe.reply_lines(tlvs), ['DHCP [9]:', '    off', '    on', 'IP address [4]: 1.2.3.4'])
        self.assertEqual(describe.reply_lines(tlvs, {st.DHCP}), ['IP address [4]: 1.2.3.4'])


class SettingsTest(unittest.TestCase):
    def test_names_are_unique(self):
        self.assertEqual(len(st.NAMES), len(st.NUMBERS))

    def test_actions_are_never_readable(self):
        for number in (st.USERNAME, st.PASSWORD, st.CONFIG_FILE, st.REBOOT, 774, 1280, 1536, st.SAVE, 0, 0xffff, 70000):
            self.assertFalse(st.is_readable(number), number)
        for number in [st.TOKEN, *st.LAYOUT, *st.SCAN_QUICK, *st.SCAN_ALL]:
            self.assertTrue(st.is_readable(number), number)

    def test_scan_covers_the_known_settings(self):
        for number in st.LAYOUT:
            self.assertIn(number, st.SCAN_QUICK)
            self.assertIn(number, st.SCAN_ALL)
        self.assertEqual((len(st.SCAN_ALL), len(set(st.SCAN_ALL))), (911, 911))
