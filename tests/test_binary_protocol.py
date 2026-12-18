import unittest

import protocol
from binary import (
    from_cstring,
    mac_to_bytes,
    mac_to_str,
    mask_to_ports,
    ports_to_mask,
    to_cstring,
)

# real packets, from https://github.com/rgl/ansible-collection-tp-link-easy-smart-switch
TOKEN_REQUEST = bytes.fromhex('5d753ad08a821613a93f0640dc1e7f9f422ba2f5d787aeed508f731dc202909a521281c6d8d52b36')
TOKEN_REPLY = bytes.fromhex('5d763ad08a821613a93f0640dc1e7f9f422ba2f5d78baeed508f314ac202909aa4ec81c6')


class BinaryTest(unittest.TestCase):
    def test_mac(self):
        self.assertEqual(mac_to_bytes('0a:ff:00:01:02:03'), b'\x0a\xff\0\1\2\3')
        self.assertEqual(mac_to_str(b'\x0a\xff\0\1\2\3'), '0a:ff:00:01:02:03')

    def test_ports(self):
        self.assertEqual(ports_to_mask([1, 3, 8, 3]), 0b10000101)
        self.assertEqual(mask_to_ports(0b10000101), [1, 3, 8])
        self.assertEqual((ports_to_mask([]), mask_to_ports(0)), (0, []))

    def test_cstring(self):
        self.assertEqual(to_cstring('abc'), b'abc\0')
        self.assertEqual(from_cstring(b'abc\0rest'), 'abc')
        self.assertEqual(from_cstring(b'a\xff'), 'a\ufffd')


class ProtocolTest(unittest.TestCase):
    def test_real_packets(self):
        header, tlvs = protocol.decode(TOKEN_REQUEST)
        self.assertEqual(tlvs, [(2305, b'')])
        self.assertEqual((header['version'], header['op_code'], header['sequence_id'], header['token_id']),
                         (1, protocol.GET, 266, 13600))
        self.assertEqual(protocol.encode(header, tlvs), TOKEN_REQUEST)
        header, tlvs = protocol.decode(TOKEN_REPLY)
        self.assertEqual((header['op_code'], header['sequence_id'], header['token_id'], tlvs),
                         (protocol.REPLY, 266, 30583, []))

    def test_layout(self):
        header = dict(protocol.BLANK_HEADER, switch_mac=b'\2' * 6, host_mac=b'\3' * 6, sequence_id=0x0102)
        self.assertEqual(protocol.crypt(protocol.encode(header, [(0x1234, b'abc')])).hex(),
                         '0100' + '02' * 6 + '03' * 6 + '0102' + '00000000' + '002b' + '0000' * 3 + '00000000'
                         + '12340003616263' + 'ffff0000')

    def test_long_packet(self):
        """The encryption state repeats after 256 bytes"""
        tlvs = [(1, bytes(range(256))), (65000, b''), (2, b'\1' * 900)]
        header = dict(protocol.BLANK_HEADER, token_id=5)
        decoded, values = protocol.decode(protocol.encode(header, tlvs))
        self.assertEqual(values, tlvs)
        self.assertEqual(decoded, dict(header, check_length=32 + 3 * 4 + 1156 + 4))

    def test_invalid_packets(self):
        valid = protocol.crypt(protocol.encode(protocol.BLANK_HEADER, [(1, b'abc')]))
        for broken in (b'', bytes(26) + protocol.PACKET_END, valid[:20], valid[:-1], valid[:-4] + b'\0\0\0\0',
                       valid[:32] + protocol.PACKET_END[:2],                  # shorter than a header with end
                       valid[:32] + b'\0\1' + protocol.PACKET_END,            # half of a type and length
                       valid[:32] + b'\0\1\0\4abc' + protocol.PACKET_END):    # value too short
            with self.subTest(broken.hex()), self.assertRaises(ValueError):
                protocol.decode(protocol.crypt(broken))
