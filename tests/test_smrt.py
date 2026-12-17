import contextlib, io, os, sys, tempfile, unittest
from unittest import mock

sys.path[:0] = [os.path.join(os.path.dirname(__file__), '..'), os.path.dirname(__file__)]
import describe
import smrt
from interfaces import list_interfaces, parse_sockaddr
from fake_switch import FakeSwitch
from network import Network
from protocol import Protocol


def sw_layout():
    import switch
    return switch.LAYOUT


class FakeSocket:
    def __init__(self, sw): self.sw, self.q, self.t = sw, [], 10
    def gettimeout(self): return self.t
    def settimeout(self, t): self.t = t
    def setblocking(self, b): self.t = None if b else 0
    def sendto(self, data, addr):
        self.sw.seen.append((Protocol.interpret_header(Protocol.decode(data)[:32])['op_code'], addr[0]))
        own = '.'.join(map(str, self.sw.sys[4]))
        if addr[0] == '255.255.255.255' or addr[0] == own and self.sw.unicast:
            self.q += self.sw.handle(data)
    def recvfrom(self, n):
        if not self.q: raise TimeoutError
        return self.q.pop(0), ('192.168.0.1', 29808)


class Test(unittest.TestCase):
    def setUp(self):
        self.sw = FakeSwitch(Protocol)

    def run_cli(self, *argv, ok=True, pw='admin'):
        def net(interface, mac):
            n = Network.__new__(Network)
            n.switch_mac, n.sequence_id, n.interface, n.ip_address = mac, 1, 'x', '192.168.0.5'
            n.header = Protocol.header['blank'].copy()
            n.header['host_mac'] = b'\1' * 6
            n.ss = n.rs = FakeSocket(self.sw)
            n.set_switch_mac(mac)
            return n
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = smrt.main(['-y', '-p', pw, *argv], net)
        self.assertEqual(code == 0, ok, out.getvalue() + err.getvalue())
        return out.getvalue() + err.getvalue()

    def hexes(self, t): return {k: v.hex() for k, v in self.sw.rows[t].items()}

    def test_all_reads(self):
        for c in 'info check ports stats lag igmp mirror loop vlan-mode vlan pvid port-vlan qos bandwidth storm ip hostname'.split():
            self.run_cli(c)
        self.assertIn('0 problem', self.run_cli('check'))
        self.assertIn('4000000000', self.run_cli('stats'))

    def test_port(self):
        self.run_cli('port', '2,7-8', '--state', 'off', '--speed', '1000full', '--flow', 'on')
        self.assertEqual([self.hexes(4096)[p] for p in (1, 2, 8)],
                         ['01010001060000', '02000006000100', '08000006000100'])
        self.run_cli('port', '2', '--speed', '100full', ok=False)
        self.run_cli('port', '9', '--state', 'on', ok=False)

    def test_vlan_with_pvid(self):
        self.run_cli('vlan', '--vlan', '20', '--vlan_member', '1,5', ok=False)  # mode off
        self.run_cli('vlan-mode', '8021q')
        out = self.run_cli('vlan', '--vlan', '300', '--vlan_name', 'IoT', '--vlan_member', '1,5,6',
                           '--vlan_tagged', '1', '--vlan_pvid', '5,6')
        self.assertEqual(self.hexes(8705)[300], '012c0000003100000001496f5400')
        self.assertEqual(self.hexes(8706)[5], '05012c')
        self.assertIn('5=300', out)
        self.run_cli('vlan', '--vlan', '300', '--vlan_member', '1,5')  # keeps name and tag
        self.assertEqual(self.hexes(8705)[300], '012c0000001100000001496f5400')
        self.run_cli('vlan', '--vlan', '300', '--delete')
        self.assertNotIn(300, self.sw.rows[8705])

    def test_lag_mirror_loop_igmp(self):
        self.run_cli('lag', '2', '--ports', '6,7')
        self.assertEqual(self.hexes(4608)[2], '0200000060')
        self.run_cli('lag', '2', '--delete')
        self.assertEqual(self.hexes(4608)[2], '0200000000')
        self.run_cli('lag', '3', '--ports', '6,7', ok=False)
        self.run_cli('mirror', '--to', '8', '--ingress', '1,2', '--egress', '1')
        self.assertEqual(self.hexes(16640)[0], '01080000000300000001')
        self.run_cli('mirror', '--off')
        self.assertEqual(self.hexes(16640)[0], '00' * 10)
        self.run_cli('loop', 'on'); self.run_cli('igmp', 'on', '--suppression', 'on')
        self.assertEqual([self.hexes(t)[0] for t in (17152, 4352, 4354)], ['01'] * 3)

    def test_qos_rates(self):
        self.run_cli('qos', '--mode', 'port', '--ports', '3', '--priority', '4')
        self.assertEqual(self.hexes(12289)[3], '0303')
        self.run_cli('bandwidth', '3', '--ingress', '1000', '--egress', '64')
        self.assertEqual(self.hexes(12544)[3], '0301000003c0')
        self.run_cli('storm', '3', '--types', 'broadcast', '--rate', '640', ok=False)
        self.run_cli('storm', '4', '--types', 'broadcast', 'unicast', '--rate', '640')
        self.assertEqual(self.hexes(12800)[4], '040101000100000280')
        self.run_cli('storm', '4', '--off')
        self.assertEqual(self.hexes(12800)[4], '040000000000000000')

    def test_system(self):
        self.run_cli('hostname', 'keller')
        self.run_cli('ip', '--address', '10.0.0.2', '--gateway', '10.0.0.1')
        self.assertEqual((self.sw.sys[2], self.sw.sys[4]), (b'keller\0', b'\x0a\0\0\2'))
        self.run_cli('ip', '--address', '10.0.0.2', '--gateway', '10.9.0.1', ok=False)
        with mock.patch.dict(os.environ, SMRT_NEW_PASSWORD='neu_1'):
            self.run_cli('passwd')
        self.assertEqual(self.sw.pw, b'neu_1')
        self.run_cli('--save', 'loop', 'on', pw='neu_1')
        self.run_cli('reboot', pw='neu_1')
        self.assertEqual(self.sw.log, [(2304, b''), (773, b'\1')])
        with tempfile.TemporaryDirectory() as d:
            self.run_cli('backup', d + '/c', pw='neu_1')
            self.assertEqual(os.path.getsize(d + '/c'), 1500)

    def test_safety(self):
        before = {t: dict(r) for t, r in self.sw.rows.items()}
        self.run_cli('-n', 'port', '2', '--state', 'off')
        self.assertIn('FAIL', (self.sw.rows[12800].update({1: bytes(7)}), self.run_cli('check'))[1])
        self.run_cli('storm', '4', '--off', ok=False)      # unknown layout: refused
        self.sw.rows[12800] = before[12800]
        self.run_cli('loop', 'on', pw='falsch', ok=False)
        self.sw.refuse = 7405
        self.assertIn('QoS priorities', self.run_cli('lag', '1', '--ports', '1,2', ok=False))
        self.assertEqual(before, self.sw.rows)
        self.sw.refuse = None
        self.sw.apply = lambda t, v: None                  # accepted but not kept
        self.assertIn('reports', self.run_cli('loop', 'on', ok=False))

    def test_cable(self):
        seen = []
        def cable(v):
            seen.append(v.hex())
            return [v[:1] + b'\2\0\0\0\x0c']
        self.sw.cable = cable
        out = self.run_cli('cable', '3,4')
        self.assertEqual(seen, ['030100000000', '040100000000'])
        self.assertRegex(out, r'3 +open +12 +03:02:00:00:00:0c')
        self.assertNotIn('permanent', out)
        self.run_cli('-n', 'cable', '3')
        self.assertEqual(len(seen), 2)
        self.sw.cable = lambda v: []
        self.run_cli('cable', '3', ok=False)

    def test_foreign_replies(self):
        """Replies to other requests or computers come first, each packet twice"""
        real = self.sw.handle
        def change(packet, **fields):
            head, body = Protocol.split(Protocol.decode(packet))
            head = Protocol.interpret_header(head)
            for k, v in fields.items():
                head[k] = v(head[k])
            wrong = [(4352, b'\1')] if fields else Protocol.split_tlvs(body)
            return Protocol.encode(Protocol.assemble_packet(head, wrong))
        def handle(p):
            out = real(p)
            noise = [change(r, **f) for r in out for f in (
                {'sequence_id': lambda s: s - 1}, {'host_mac': lambda m: b'\x09' * 6},
                {'switch_mac': lambda m: b'\7' * 6}, {'op_code': lambda o: 6 - o})]
            return noise + [r for r in out for _ in (1, 2)]
        self.sw.handle = handle
        self.assertIn('snooping off', self.run_cli('-s', '02:02:02:02:02:02', 'igmp'))
        with tempfile.TemporaryDirectory() as d:
            self.run_cli('-s', '02:02:02:02:02:02', 'backup', d + '/c')
            self.assertEqual(os.path.getsize(d + '/c'), 1500)

    def test_real_stats_packet(self):
        """Port 5 of the capture in issue 5 of philippechataignon/smrt"""
        v = bytes([5, 1, 6]) + (-966287098 % 2**32).to_bytes(4, 'big') + bytes(4) + \
            (1453967463).to_bytes(4, 'big') + bytes(4)
        self.assertEqual(Protocol.interpret_value(v, 'stat'), (5, 1, 6, 3328680198, 0, 1453967463, 0))

    def test_v1_without_suppression(self):
        self.sw.silent = {4354}
        out = self.run_cli('check')
        self.assertIn('n/a', out)
        self.assertIn('0 problem', out)
        self.run_cli('igmp', 'on')
        self.run_cli('igmp', '--suppression', 'on', ok=False)
        self.sw.silent = {4352}
        self.assertIn('1 problem', self.run_cli('check'))

    def targets(self, op_code):
        return {a for o, a in self.sw.seen if o == op_code}

    def test_unicast(self):
        BC = '255.255.255.255'
        for mac in ([], ['-s', '02-02-02-02-02-02']):
            self.sw.seen.clear()
            self.assertNotIn('warning', self.run_cli(*mac, 'loop', 'on'))
            self.assertEqual(self.targets(0), {BC})
            self.assertEqual(self.targets(1) | self.targets(3), {'192.168.0.1'})
        self.sw.seen.clear()
        self.run_cli('-b', 'loop')
        self.assertEqual(self.targets(3), {BC})
        # follows the switch to its new address
        self.sw.seen.clear()
        self.assertIn('192.168.0.9', self.run_cli('--save', 'ip', '--address', '192.168.0.9'))
        self.assertEqual(self.targets(3), {'192.168.0.1', '192.168.0.9'})
        self.assertEqual(self.sw.log, [(2304, b'')])
        # falls back with a warning
        self.sw.unicast = False
        self.sw.seen.clear()
        self.assertIn('warning: the login is broadcast', self.run_cli('loop'))
        self.assertEqual(self.targets(3), {BC})
        self.sw.unicast, self.sw.sys[4] = True, bytes([10, 0, 0, 1])
        self.assertIn('not in the network', self.run_cli('loop'))
        self.run_cli('-s', '09:09:09:09:09:09', 'loop', ok=False)

    def test_scan(self):
        real, asked = self.sw.handle, []
        def handle(p):
            head, body = Protocol.split(Protocol.decode(p))
            if Protocol.interpret_header(head)['op_code'] == 1:
                asked.extend(t for t, _ in Protocol.split_tlvs(body))
            return real(p)
        self.sw.handle = handle
        self.sw.rows[17000] = {0: b'\x2a'}
        self.sw.rows[4355] = {0: b'\x2a'}
        out = self.run_cli('scan')
        self.assertRegex(out, r'4355 0x1103 \*\*\* unknown \*\*\* +2a')
        self.run_cli('scan', '--all')
        # no request that may reboot, reset, save or update
        self.assertEqual({t for t in asked if t >> 8 in (2, 3, 5, 6, 9)}, {2305})
        self.assertGreater(len(set(asked)), 800)
        # single lost replies do not hide a setting
        lost = set()
        def lossy(p):
            body = Protocol.split_tlvs(Protocol.split(Protocol.decode(p))[1])
            t = body[0][0] if body else None
            if t in (8704, 12544, 4355) and t not in lost:
                lost.add(t)
                return []
            return real(p)
        self.sw.handle = lossy
        out = self.run_cli('-b', 'scan')
        self.assertEqual(lost, {8704, 12544, 4355})
        for t in lost:
            self.assertIn('%5d 0x' % t, out)
        self.assertIn('Unknown: 4355', out)
        self.sw.handle = handle
        sets = self.sw.sets
        for n in ('773', '1280', '1536', '2304', 'reboot', 'password'):
            asked.clear()
            self.run_cli('get', n, ok=False)
            self.assertEqual(set(asked), {2305})
        self.assertEqual(self.sw.sets, sets + 6)          # logins only

    def test_human(self):
        def text(dtype, *rows): return describe.lines(dtype, [bytes.fromhex(r) for r in rows])
        self.assertEqual(text(8705, '0001000000ff0000000044656661756c745f564c414e00',
                              '0063000000c0000000c0564c414e393900'),
                         ['802.1Q VLANs [8705]:', '    VLAN 1 "Default_VLAN": untagged 1-8, tagged none',
                          '    VLAN 99 "VLAN99": untagged none, tagged 7-8'])
        self.assertEqual(text(12544, '010000000000', '020000000000', '030100000400'),
                         ['Ingress limit [12544]:', '    port 1-2: unlimited', '    port 3: 1024 kbit/s'])
        self.assertIn('29932 good, 654 bad (2.1 %)', text(16384, '080106000073a900000000000074ec0000028e')[0])
        # whatever does not fit stays raw
        self.assertEqual(text(12800, '0102'), ['Storm control [12800]: raw 01:02'])
        self.assertEqual(text(17152, '07'), ['Loop prevention [17152]: raw 07'])
        self.assertEqual(text(4355, '2a'), ['*** unknown *** [4355]: raw 2a'])
        self.sw.rows[4355] = {0: b'\x2a'}
        out = self.run_cli('scan', '-H')
        self.assertNotIn('0x', out)
        self.assertIn('[4355]: raw 2a', out)
        self.assertIn('IGMP groups [4353]: no entries', out)
        self.assertEqual(out.count('Ports [4096]'), 1)
        self.assertIn('MTU VLAN [8192]: off', self.run_cli('get', '-H', 'mtu_vlan'))
        # every setting with a known layout has a text
        for t in sw_layout():
            for v in self.sw.rows[t].values():
                self.assertNotIn('raw', describe.lines(t, [v])[0])

    def test_interfaces(self):
        self.assertTrue(list_interfaces())
        # the byte layouts of Linux (little endian) and macOS
        linux_ll = bytes.fromhex('1100 0000 02000000 0100 00 06 aabbccddeeff 0000')
        mac_dl = bytes([20, 18, 4, 0, 6, 3, 6, 0]) + b'en0' + bytes.fromhex('aabbccddeeff') + bytes(3)
        mac_in = bytes([16, 2, 0, 0, 192, 168, 0, 5]) + bytes(8)
        if sys.byteorder == 'little':
            self.assertEqual(parse_sockaddr(lambda n: linux_ll[:n], True), (17, 'aa:bb:cc:dd:ee:ff'))
        self.assertEqual(parse_sockaddr(lambda n: mac_dl[:n], False), (18, 'aa:bb:cc:dd:ee:ff'))
        self.assertEqual(parse_sockaddr(lambda n: mac_in[:n], False), (2, '192.168.0.5'))

    def test_lost_reply(self):
        self.sw.lose = 0
        real, count = self.sw.handle, []
        def handle(p):
            count.append(1)
            return [] if len(count) == 5 else real(p)      # loses one read
        self.sw.handle = handle
        self.run_cli('loop')


if __name__ == '__main__':
    unittest.main()
