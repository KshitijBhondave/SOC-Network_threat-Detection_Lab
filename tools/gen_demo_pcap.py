#!/usr/bin/env python3
import argparse
import os
import random
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "attacker"))
from pktlib import (build_dns_query, build_txt_response, craft_ack, craft_ip,
                    craft_syn, craft_tcp, craft_udp, encode_chunk)

ATTACKER = "10.0.0.5"
VICTIM = "10.0.0.10"
RESOLVER = "192.168.1.1"
FP_HOST = "10.0.0.20"
FP_DOMAIN = "cdn.example.net"
BASE = 1700000000.0
D_PORT = 53


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1e6)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


def eth(payload):
    return bytes.fromhex("aabbcc000002") + bytes.fromhex("aabbcc000001") + struct.pack("!H", 0x0800) + payload


def dns_pkt(src_ip, src_port, dst_ip, qname, qtype=1, tid=None):
    q, tid = build_dns_query(qname, qtype=qtype, tid=tid)
    return eth(craft_udp(src_ip, dst_ip, src_port, D_PORT, q)), tid


def dns_resp_pkt(dst_ip, dport, qname, qtype, tid, txt):
    resp = build_txt_response(tid, qname, qtype, 1, [txt])
    return eth(craft_udp(VICTIM, dst_ip, D_PORT, dport, resp))


def main():
    ap = argparse.ArgumentParser(description="Generate a demo pcap: benign traffic + DNS tunnel + port scan")
    ap.add_argument("--out", default="demo.pcap")
    ap.add_argument("--chunks", type=int, default=30)
    ap.add_argument("--fp-queries", type=int, default=18,
                    help="benign high-entropy CDN queries for false-positive analysis (0 = off)")
    args = ap.parse_args()

    pkts = []
    ts = BASE

    def emit(pkt):
        nonlocal ts
        pkts.append((ts, pkt))

    benign = [("google.com", 1), ("github.com", 1), ("example.org", 1)]
    for name, qt in benign:
        p, tid = dns_pkt(RESOLVER, 5353, VICTIM, name, qt)
        emit(p)
        emit(dns_resp_pkt(RESOLVER, 5353, name, qt, tid, "1.2.3.4"))
        ts += 0.3

    rnd = random.Random(1337)
    ts += 1.0
    for i in range(args.fp_queries):
        label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(32))
        qname = "%s.%s" % (label, FP_DOMAIN)
        q, tid = dns_pkt(FP_HOST, 40000, VICTIM, qname, 1)
        emit(q)
        emit(dns_resp_pkt(FP_HOST, 40000, qname, 1, tid, "203.0.113.10"))
        ts += 0.2

    payload = os.urandom(args.chunks * 32)
    chunks = [payload[i:i + 32] for i in range(0, len(payload), 32)]
    sid = "ab12cd"
    ts += 1.0
    q, tid = dns_pkt(ATTACKER, 60000, VICTIM, "start.%s.%d.tun.lab.local" % (sid, len(chunks)), 16)
    emit(q)
    emit(dns_resp_pkt(ATTACKER, 60000, "start.%s.%d.tun.lab.local" % (sid, len(chunks)), 16, tid, "ready %d" % len(chunks)))
    ts += 0.05
    for i, c in enumerate(chunks):
        qname = "%04d.%s.%s.tun.lab.local" % (i, encode_chunk(c), sid)
        q, tid = dns_pkt(ATTACKER, 60000, VICTIM, qname, 16)
        emit(q)
        emit(dns_resp_pkt(ATTACKER, 60000, qname, 16, tid, "ack %04d" % i))
        ts += 0.05
    q, tid = dns_pkt(ATTACKER, 60000, VICTIM, "end.%s.tun.lab.local" % sid, 16)
    emit(q)
    emit(dns_resp_pkt(ATTACKER, 60000, "end.%s.tun.lab.local" % sid, 16, tid, "done %d" % len(payload)))
    ts += 0.05

    ts += 2.0
    open_ports = {22, 3306, 5432, 6379, 8000, 8080, 8443, 9000}
    all_ports = list(range(1, 41)) + [3306, 5432, 6379, 8000, 8080, 8443, 9000]
    seq = random.getrandbits(32)
    for i, port in enumerate(all_ports):
        sport = 50000 + i
        emit(eth(craft_syn(ATTACKER, VICTIM, sport, port, seq=seq + i)))
        ts += 0.02
        if port in open_ports:
            emit(eth(craft_ip(VICTIM, ATTACKER, 6, craft_tcp(VICTIM, ATTACKER, port, sport, flags=0x12, seq=777, ack=seq + i + 1))))
            emit(eth(craft_ack(ATTACKER, VICTIM, sport, port, seq=seq + i + 1, ack=778)))
            ts += 0.02
        else:
            emit(eth(craft_ip(VICTIM, ATTACKER, 6, craft_tcp(VICTIM, ATTACKER, port, sport, flags=0x14, seq=0, ack=seq + i + 1))))
        ts += 0.005

    ts += 1.0
    for name, qt in benign:
        p, tid = dns_pkt(RESOLVER, 5353, VICTIM, name, qt)
        emit(p)
        ts += 0.3

    write_pcap(args.out, pkts)
    print("[+] wrote %s: %d packets, %d tunnel chunks, %d-port scan, %d benign FP queries" % (
        args.out, len(pkts), len(chunks), len(all_ports), args.fp_queries))


if __name__ == "__main__":
    main()
