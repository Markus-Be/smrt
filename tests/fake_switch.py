"""A simulated switch: keeps settings, checks token and login. Not a real firmware."""
import struct

BC = '255.255.255.255'


class FakeSwitch:
    MAC = b'\x02' * 6

    def __init__(self, protocol):
        self.P = protocol
        self.user, self.pw, self.token = b'admin', b'admin', 77
        self.unicast, self.seen = True, []  # answers to its own address; (op code, destination)
        self.silent = set()  # settings that are never answered
        self.cable = None  # function: request value -> reply values
        self.sets, self.log, self.lose, self.refuse = 0, [], 0, None
        n = range(1, 9)
        self.sys = {1: b'TL-SG108E\0', 2: b'TL-SG108E\0', 3: self.MAC, 7: b'1.1.2 Build 20141017\0',
                    8: b'TL-SG108E 1.0\0', 9: b'\0', 4: bytes([192, 168, 0, 1]),
                    5: bytes([255, 255, 255, 0]), 6: bytes([192, 168, 0, 254])}
        self.rows = {
            4096: {p: bytes([p, 1, 0, 1, 6 if p == 1 else 0, 0, 0]) for p in n},
            4608: {g: bytes([g, 0, 0, 0, 0]) for g in (1, 2)},
            4352: {0: b'\0'}, 4354: {0: b'\0'}, 4353: {}, 17152: {0: b'\0'}, 16640: {0: bytes(10)},
            8192: {0: b'\0\1'}, 8448: {0: b'\1'}, 8449: {1: b'\1\0\0\0\xff'}, 8704: {0: b'\0'},
            8705: {}, 8706: {p: bytes([p, 0, 1]) for p in n},
            12288: {0: b'\0'}, 12289: {p: bytes([p, 0]) for p in n},
            12544: {p: bytes([p]) + bytes(5) for p in n}, 12545: {p: bytes([p]) + bytes(5) for p in n},
            12800: {p: bytes([p]) + bytes(8) for p in n},
            16384: {p: bytes([p, 1, 6]) + struct.pack('!IIII', 10, 0, 4000000000, 0) for p in n}}

    def apply(self, t, v):
        if t in self.sys:
            self.sys[t] = v
        elif t == 514:
            pass  # the old password, checked above
        elif t == 513:
            self.user = v[:-1]
        elif t == 515:
            self.pw = v[:-1]
        elif t in (2304, 773):
            self.log.append((t, v))
        elif t == 8705:
            vid, m, tagged = struct.unpack('!HII', v[:10])
            if self.rows[8704][0] == b'\1':
                self.rows[t].pop(vid, None)
                if m:
                    self.rows[t][vid] = v
        elif t == 4096:
            self.rows[t][v[0]] = v[:2] + b'\0' + v[3:4] + b'\0' + v[5:6] + b'\0'
        elif len(next(iter(self.rows[t].values()))) == 1 or t in (8192, 16640):
            self.rows[t][0] = v
            if t == 8704:
                self.rows[8448][0] = b'\0' if v == b'\1' else self.rows[8448][0]
                self.rows[8705] = {1: struct.pack('!HII', 1, 255, 0) + b'Default\0'} if v == b'\1' else {}
        else:
            self.rows[t][v[0]] = v

    def handle(self, packet):
        """Encoded request -> list of encoded replies"""
        P = self.P
        head, body = P.split(P.decode(packet))
        h, tlvs = P.interpret_header(head), P.split_tlvs(body)
        if h['op_code'] and h['switch_mac'] != self.MAC:
            return []
        if self.lose:
            self.lose -= 1
            return []
        err, out, frags = 0, [], None
        if h['op_code'] == 0:
            out = list(self.sys.items())
        elif h['op_code'] == 1:
            t = tlvs[0][0]
            if t in self.silent:
                return []
            if len(tlvs) > 1:
                err = 1
            elif t in self.rows:
                out = [(t, v) for v in self.rows[t].values()]
            elif t != 2305:
                err = 1
            else:
                out = [(2305, b'')]
        else:
            self.sets += 1
            if h['token_id'] != self.token or tlvs[:2] != [(512, self.user + b'\0'), (514, self.pw + b'\0')]:
                err = 7503
            elif self.refuse and len(tlvs) > 2:
                err = self.refuse
            elif tlvs[2:] == [(768, b'')]:
                frags = [[(768, b'\x23\x89' * 700)], [(768, b'\x01' * 100)]]
            elif tlvs[2:] and tlvs[2][0] == 16896:
                out = [(16896, v) for v in self.cable(tlvs[2][1])]
            else:
                for t, v in tlvs[2:]:
                    self.apply(t, v)
        self.token += 1
        h.update(switch_mac=self.MAC, op_code=4 if h['op_code'] == 3 else 2, error_code=err, token_id=self.token)
        replies = []
        for i, part in enumerate(frags or [out]):
            h['fragment_offset'] = int(bool(frags) and i == 0)
            replies.append(P.encode(P.assemble_packet(h, part)))
        return replies
