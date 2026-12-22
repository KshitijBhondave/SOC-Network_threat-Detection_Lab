#!/usr/bin/env python3
import argparse
import random
import socket
import time

from pktlib import craft_syn
from pktlib_shared import parse_ip, parse_tcp


def parse_ports(spec):
    ports = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def connect_scan(target, ports, timeout):
    results = {}
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((target, port))
            results[port] = "open"
        except socket.timeout:
            results[port] = "filtered"
        except ConnectionRefusedError:
            results[port] = "closed"
        except OSError:
            results[port] = "error"
        finally:
            s.close()
    return results


def syn_scan(target, ports, timeout, src_ip):
    send = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    send.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    recv = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    recv.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    recv.settimeout(timeout)
    results = {}
    for port in ports:
        sport = 40000 + (port % 20000)
        send.sendto(craft_syn(src_ip, target, sport, port), (target, 0))
        try:
            data, _ = recv.recvfrom(65535)
        except socket.timeout:
            results[port] = "filtered"
            continue
        ip = parse_ip(data)
        if not ip:
            results[port] = "filtered"
            continue
        tcp = parse_tcp(ip["payload"])
        if not tcp or tcp["sport"] != port:
            results[port] = "filtered"
            continue
        if tcp["flags"] & 0x12 == 0x12:
            results[port] = "open"
        elif tcp["flags"] & 0x04:
            results[port] = "closed"
        else:
            results[port] = "filtered"
    return results


def main():
    ap = argparse.ArgumentParser(description="TCP port scanner (connect or raw SYN mode)")
    ap.add_argument("--target", required=True, help="victim IP address")
    ap.add_argument("--ports", default="1-1024", help="port list, e.g. 22,80,443 or 1-1000")
    ap.add_argument("--mode", choices=["connect", "syn"], default="syn")
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--source", help="source IP (defaults to local IP)")
    args = ap.parse_args()

    ports = parse_ports(args.ports)
    print("[*] Scanning %s ports on %s (mode=%s)" % (len(ports), args.target, args.mode))
    start = time.time()

    if args.mode == "syn":
        src_ip = args.source or socket.gethostbyname(socket.gethostname())
        try:
            results = syn_scan(args.target, ports, args.timeout, src_ip)
        except PermissionError:
            print("[-] SYN scan needs raw sockets (run as root: sudo python3 scanner.py ...). Use --mode connect instead.")
            return
    else:
        results = connect_scan(args.target, ports, args.timeout)

    elapsed = time.time() - start
    open_ports = [p for p, s in results.items() if s == "open"]
    closed = [p for p, s in results.items() if s == "closed"]
    filtered = [p for p, s in results.items() if s == "filtered"]

    print("[+] Done in %.2fs: %d open, %d closed, %d filtered" % (elapsed, len(open_ports), len(closed), len(filtered)))
    if open_ports:
        print("[+] Open ports: %s" % ", ".join(str(p) for p in open_ports))
    else:
        print("[-] No open ports found")


if __name__ == "__main__":
    main()
