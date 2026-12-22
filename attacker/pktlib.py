import base64
import random
import socket
import struct

from pktlib_shared import parse_dns, build_txt_response, qtype_name


def ip_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def craft_ip(src, dst, proto, payload, ttl=64, ident=None):
    total = 20 + len(payload)
    ident = ident if ident is not None else random.randint(0, 0xFFFF)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, ident, 0, ttl, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    csum = ip_checksum(header)
    return header[:10] + struct.pack("!H", csum) + header[12:] + payload


def tcp_checksum(src, dst, tcp_segment):
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 6, 0, len(tcp_segment))
    if len(tcp_segment) % 2:
        tcp_segment += b"\x00"
    total = pseudo + tcp_segment
    s = sum(struct.unpack("!%dH" % (len(total) // 2), total))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def craft_tcp(src, dst, sport, dport, flags=0x02, seq=0, ack=0, win=64240, payload=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, win, 0, 0)
    csum = tcp_checksum(src, dst, seg + payload)
    return seg[:16] + struct.pack("!H", csum) + seg[18:] + payload


def craft_syn(src, dst, sport, dport, seq=None):
    return craft_ip(
        src, dst, 6,
        craft_tcp(src, dst, sport, dport, flags=0x02, seq=seq if seq is not None else random.getrandbits(32)),
    )


def craft_ack(src, dst, sport, dport, seq, ack):
    return craft_ip(src, dst, 6, craft_tcp(src, dst, sport, dport, flags=0x10, seq=seq, ack=ack))


def craft_udp(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return craft_ip(src, dst, 17, udp)


def build_dns_query(qname, qtype=16, tid=None):
    tid = tid if tid is not None else random.randint(0, 0xFFFF)
    q = bytearray()
    for label in qname.split("."):
        b = label.encode("ascii")
        if len(b) > 63:
            raise ValueError("label too long: %s" % label)
        q.append(len(b))
        q += b
    q.append(0)
    q += struct.pack("!HH", qtype, 1)
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + bytes(q), tid


def encode_chunk(data):
    return base64.b32encode(data).decode("ascii")


def decode_chunk(s):
    return base64.b32decode(s.strip().upper().replace(".", ""))
