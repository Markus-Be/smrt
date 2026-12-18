"""Packets of the management protocol: header, encryption and TLVs (type, length, value)"""
import struct

# op codes
DISCOVERY, GET, REPLY, SET, SET_REPLY = range(5)
REPLY_TO = {DISCOVERY: REPLY, GET: REPLY, SET: SET_REPLY}

HEADER_FORMAT = '!bb6s6shihhhhi'
HEADER_LENGTH = struct.calcsize(HEADER_FORMAT)
BLANK_HEADER = {
    'version': 1,
    'op_code': DISCOVERY,
    'switch_mac': bytes(6),
    'host_mac': bytes(6),
    'sequence_id': 0,
    'error_code': 0,
    'check_length': 0,
    'fragment_offset': 0,  # 1 = more packets follow
    'flag': 0,
    'token_id': 0,
    'checksum': 0,
}
PACKET_END = b'\xff\xff\x00\x00'

# the same in every switch, published by several projects
KEY = (
    b'Ei2HNryt8ysSdRRI54XNQHBEbOIRqNjQgYxsTmuW3srSVRVFyLh8mwvhBLPFQph3'
    b'ecDMLnDtjDUdrUwt7oTsJuYl72hXESNiD6jFIQCtQN1unsmn3JXjeYwGJ55pqTkV'
    b'yN2OOm3vekF6G1LM4t3kiiG4lGwbxG4CG1s5Sli7gcINFBOLXQnPpsQNWDmPbOm7'
    b'4mE7eyR3L7tk8tUhI17FLKm11hrrd1ck74bMw3VYSK3X5RrDgXelewMU6o1tJ3iX')


def key_schedule(key):
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 255
        state[i], state[j] = state[j], state[i]
    return bytes(state)


INITIAL_STATE = key_schedule(KEY)


def crypt(data):
    """RC4, starts anew for every packet. Encrypts and decrypts"""
    state = bytearray(INITIAL_STATE)
    result = bytearray()
    j = 0
    for count, byte in enumerate(data, start=1):
        i = count & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        result.append(byte ^ state[(state[i] + state[j]) & 255])
    return bytes(result)


def encode(header, tlvs):
    """Encrypted packet from a header and [(type, value)]"""
    payload = b''.join(struct.pack('!HH', number, len(value)) + value for number, value in tlvs)
    fields = dict(header, check_length=HEADER_LENGTH + len(payload) + len(PACKET_END))
    packed = struct.pack(HEADER_FORMAT, *(fields[name] for name in BLANK_HEADER))
    return crypt(packed + payload + PACKET_END)


def decode(packet):
    """(header, [(type, value)]) of an encrypted packet; ValueError if it is not valid"""
    data = crypt(packet)
    if len(data) < HEADER_LENGTH + len(PACKET_END) or not data.endswith(PACKET_END):
        raise ValueError("not a packet of this protocol")
    header = dict(zip(BLANK_HEADER, struct.unpack(HEADER_FORMAT, data[:HEADER_LENGTH])))
    return header, split_tlvs(data[HEADER_LENGTH:-len(PACKET_END)])


def split_tlvs(payload):
    tlvs = []
    while payload:
        if len(payload) < 4:
            raise ValueError("truncated packet")
        number, length = struct.unpack('!HH', payload[:4])
        if len(payload) < 4 + length:
            raise ValueError("truncated packet")
        tlvs.append((number, payload[4:4 + length]))
        payload = payload[4 + length:]
    return tlvs
