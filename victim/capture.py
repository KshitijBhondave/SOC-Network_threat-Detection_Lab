#!/usr/bin/env python3
import argparse
import socket
import sys
import time

from pktlib import parse_eth, read_pcap
from parser import parse_packet
from detectors.dns_ids import DNSIds
from detectors.portscan_ids import PortScanIds
from rule_engine import RuleEngine
from alert import emit
from db import DB
from splunk_hec import SplunkHEC

RECORDED = {"dns_query", "dns_response", "syn", "synack", "ack", "rst", "fin"}


def main():
    ap = argparse.ArgumentParser(description="Packet capture + DNS tunnel / port scan IDS")
    ap.add_argument("--pcap", help="read packets from a pcap file (offline mode)")
    ap.add_argument("--iface", default="eth0", help="interface to sniff (live mode, needs root)")
    ap.add_argument("--db", default="ids.db")
    ap.add_argument("--log", help="append alerts to this JSONL log file")
    ap.add_argument("--webhook", help="POST alerts as JSON to this URL")
    ap.add_argument("--allowlist", help="JSON allowlist for false-positive suppression")
    ap.add_argument("--splunk-hec", help="Splunk HEC base URL (e.g. https://splunk:8088)")
    ap.add_argument("--splunk-token", help="Splunk HEC token")
    ap.add_argument("--splunk-index", default="ids", help="Splunk index (default: ids)")
    ap.add_argument("--splunk-sourcetype", default="dns_ids:alert")
    ap.add_argument("--splunk-insecure", action="store_true", help="skip TLS verification (lab only)")
    ap.add_argument("--splunk-dry-run", help="write HEC payloads to this file instead of POSTing")
    ap.add_argument("--window", type=float, default=10.0, help="detector sliding window (s)")
    args = ap.parse_args()

    if args.splunk_hec and not args.splunk_token:
        ap.error("--splunk-hec requires --splunk-token")

    allowlist = RuleEngine.load_allowlist(args.allowlist) if args.allowlist else []
    splunk = None
    if args.splunk_hec or args.splunk_dry_run:
        splunk = SplunkHEC(
            args.splunk_hec, token=args.splunk_token, index=args.splunk_index,
            sourcetype=args.splunk_sourcetype, verify_tls=not args.splunk_insecure,
            dry_run=args.splunk_dry_run)

    db = DB(args.db)
    dns_ids = DNSIds(window=args.window)
    ps_ids = PortScanIds(window=args.window)
    engine = RuleEngine(allowlist=allowlist)
    counts = {}
    suppressed_seen = set()
    suppressed_total = 0
    start = time.time()

    def handle(ts, eth_payload):
        nonlocal suppressed_total
        ev = parse_packet(ts, eth_payload)
        if not ev:
            return
        counts[ev["kind"]] = counts.get(ev["kind"], 0) + 1
        if ev["kind"] in RECORDED:
            db.insert_packet(ev)
        obs, findings = None, []
        if ev["kind"] == "dns_query":
            obs, findings = dns_ids.analyze(ev)
        elif ev["kind"] in ("syn", "synack", "ack"):
            obs, findings = ps_ids.analyze(ev)
        if obs:
            if obs["kind"] == "dns_query":
                db.insert_dns(obs)
            else:
                db.insert_port(obs)
        alerts, suppressed = engine.evaluate(findings)
        for s in suppressed:
            suppressed_total += 1
            db.insert_suppression(s)
            key = (s["src_ip"], s["category"], s["reason"])
            if key not in suppressed_seen:
                suppressed_seen.add(key)
                print("[SUPPRESSED][%s] src=%s score=%s reason=%s" % (
                    s["category"], s["src_ip"], s["score"], s["reason"]))
        if alerts:
            emit(alerts, logfile=args.log, webhook=args.webhook, splunk=splunk)
            for a in alerts:
                db.insert_alert(a)
        db.commit()

    if args.pcap:
        print("[*] reading pcap: %s" % args.pcap)
        for ts, data in read_pcap(args.pcap):
            eth = parse_eth(data)
            if eth and eth[0] == 0x0800:
                handle(ts, eth[1])
        print("[+] pcap processed")
    else:
        print("[*] live sniffing on %s (Ctrl-C to stop)" % args.iface)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.bind((args.iface, 0))
        s.settimeout(1.0)
        try:
            while True:
                try:
                    data = s.recv(65535)
                except socket.timeout:
                    continue
                eth = parse_eth(data)
                if eth and eth[0] == 0x0800:
                    handle(time.time(), eth[1])
        except KeyboardInterrupt:
            print()

    elapsed = time.time() - start
    print("[*] summary (%.1fs):" % elapsed)
    for kind, n in sorted(counts.items()):
        print("    %-14s %d" % (kind, n))
    print("[+] suppressed by allowlist: %d finding(s), %d unique rule match(es)" % (
        suppressed_total, len(suppressed_seen)))
    print("[+] done. DB: %s | alerts: %d" % (args.db, db.stats()["alerts"]))
    db.close()


if __name__ == "__main__":
    main()
