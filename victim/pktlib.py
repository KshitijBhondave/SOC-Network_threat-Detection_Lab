import socket
import struct

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


def qtype_name(qt):
    return QTYPES.get(qt, str(qt))


def read_pcap(path):
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        else:
            raise ValueError("not a classic pcap file")
        hdr = f.read(20)
        if len(hdr) < 20:
            raise ValueError("truncated pcap header")
        _, _, _, _, _, linktype = struct.unpack(endian + "HHiiii", hdr)
        while True:
            rec = f.read(16)
            if not rec:
                break
            if len(rec) < 16:
                raise ValueError("truncated pcap record header")
            ts_sec, ts_frac, incl_len, _ = struct.unpack(endian + "IIII", rec)
            data = f.read(incl_len)
            if len(data) < incl_len:
                raise ValueError("truncated pcap packet")
            yield ts_sec + ts_frac / 1e6, data


def parse_eth(buf):
    if len(buf) < 14:
        return None
    etype = struct.unpack("!H", buf[12:14])[0]
    if etype == 0x8100:
        if len(buf) < 18:
            return None
        return struct.unpack("!H", buf[16:18])[0], buf[18:]
    return etype, buf[14:]


def parse_ip(buf):
    if len(buf) < 20:
        return None
    if buf[0] >> 4 != 4:
        return None
    ihl = (buf[0] & 0x0F) * 4
    if ihl < 20 or len(buf) < ihl:
        return None
    return {
        "src": socket.inet_ntoa(buf[12:16]),
        "dst": socket.inet_ntoa(buf[16:20]),
        "proto": buf[9],
        "payload": buf[ihl:],
    }


def parse_tcp(buf):
    if len(buf) < 20:
        return None
    sport, dport, seq, ack, off_flags, flags, win, csum, urg = struct.unpack("!HHIIBBHHH", buf[:20])
    off = ((off_flags >> 4) & 0x0F) * 4
    s = ""
    if flags & 0x01:
        s += "F"
    if flags & 0x02:
        s += "S"
    if flags & 0x04:
        s += "R"
    if flags & 0x08:
        s += "P"
    if flags & 0x10:
        s += "A"
    if flags & 0x20:
        s += "U"
    return {
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "flags_str": s or ".",
        "payload": buf[off:] if off <= len(buf) else b"",
    }


def parse_udp(buf):
    if len(buf) < 8:
        return None
    sport, dport, length, csum = struct.unpack("!HHHH", buf[:8])
    return {"sport": sport, "dport": dport, "length": length, "payload": buf[8:]}


def read_name(data, off):
    labels = []
    jumps = 0
    end = None
    while True:
        if off >= len(data):
            return None, end
        l = data[off]
        if l == 0:
            off += 1
            break
        if l & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                return None, end
            if end is None:
                end = off + 2
            off = ((l & 0x3F) << 8) | data[off + 1]
            jumps += 1
            if jumps > 32:
                return None, end
        else:
            off += 1
            if off + l > len(data):
                return None, end
            labels.append(data[off:off + l].decode("ascii", "replace"))
            off += l
    return ".".join(labels), (end if end is not None else off)


def parse_dns(data):
    if len(data) < 12:
        return None
    tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    if qd < 1:
        return None
    qname, off = read_name(data, 12)
    if qname is None or off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[off:off + 4])
    off += 4
    answers = []
    for _ in range(an):
        _, off = read_name(data, off)
        if off is None or off + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            break
        rdata = data[off:off + rdlen]
        off += rdlen
        txt = []
        if rtype == 16:
            i = 0
            while i < len(rdata):
                n = rdata[i]
                i += 1
                if i + n > len(rdata):
                    break
                txt.append(rdata[i:i + n].decode("ascii", "replace"))
                i += n
        answers.append({"type": rtype, "class": rclass, "ttl": ttl, "txt": txt, "rdata": rdata})
    return {
        "tid": tid,
        "qr": (flags >> 15) & 1,
        "opcode": (flags >> 11) & 0xF,
        "rcode": flags & 0xF,
        "qd": qd,
        "an": an,
        "qname": qname,
        "qtype": qtype,
        "qclass": qclass,
        "answers": answers,
    }


def build_txt_response(tid, qname, qtype, qclass, txt_items, ttl=60):
    question = bytearray()
    for label in qname.split("."):
        b = label.encode("ascii")
        question.append(len(b))
        question += b
    question.append(0)
    question += struct.pack("!HH", qtype, qclass)
    rdata = bytearray()
    for item in txt_items:
        b = item.encode("ascii")
        if len(b) > 255:
            b = b[:255]
        rdata.append(len(b))
        rdata += b
    answers = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, ttl, len(rdata)) + bytes(rdata)
    header = struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0)
    return bytes(header) + bytes(question) + answers
