# Usage and Lab Setup

This guide covers the single-machine demo, the two-VM lab, live capture,
attacker tools, reporting, Splunk and Grafana, and common troubleshooting.

## 1. Prerequisites

- Python 3.8 or newer (tested on Python 3.14, Linux/WSL).
- No `pip install`; everything uses the standard library.
- Root/sudo is needed only for:
  - live packet capture (`capture.py --iface ...`),
  - raw SYN scanning (`scanner.py --mode syn`),
  - binding `dns_server.py` to UDP port 53.
- WSL/Linux only for live raw sockets; offline pcap replay and reports work on
  any platform that can run Python.

All example commands below run from the repository root unless a `cd` is shown.

## 2. Single-machine demo (recommended first run)

No VMs and no root are required. The demo pcap contains:

- 3 normal DNS lookups from `192.168.1.1`,
- 18 benign high-entropy queries from `10.0.0.20` to `*.cdn.example.net`
  (deliberate false-positive traffic),
- a DNS tunnel session from `10.0.0.5` (start + 30 chunks + end, TXT qtype),
- a 47-port scan from `10.0.0.5` including SYN-ACK/ACK handshakes for open
  ports,
- 3 trailing benign DNS lookups.

```bash
mkdir -p /tmp/ids-demo
python3 tools/gen_demo_pcap.py --out /tmp/ids-demo/demo.pcap

python3 victim/capture.py \
  --pcap /tmp/ids-demo/demo.pcap \
  --db /tmp/ids-demo/ids.db \
  --log /tmp/ids-demo/alerts.jsonl \
  --splunk-dry-run /tmp/ids-demo/hec.jsonl

python3 victim/report.py --db /tmp/ids-demo/ids.db --out /tmp/ids-demo/report.html
python3 victim/incident_report.py --db /tmp/ids-demo/ids.db --out /tmp/ids-demo/incidents.html
python3 victim/incident_report.py --db /tmp/ids-demo/ids.db --out /tmp/ids-demo/incidents.md --format md
python3 victim/fp_analysis.py --db /tmp/ids-demo/ids.db --out /tmp/ids-demo/fp_analysis.md
python3 victim/fp_analysis.py --db /tmp/ids-demo/ids.db --out /tmp/ids-demo/fp_analysis.json --format json
```

Expected alerts (4):

| Category | Source | MITRE | Score | Risk | Severity / priority | Note |
|---|---|---|---|---|---|---|
| `DNS_TUNNEL` | `10.0.0.20` | T1071.004 | 2.57 | 66 | medium / P3 | benign CDN false positive |
| `DNS_TUNNEL` | `10.0.0.5` | T1071.004 | 3.44 | 78 | high / P2 | real tunnel |
| `SYN_FLOOD` | `10.0.0.5` | T1498.001 | 2.0 | 54 | medium / P3 | scan rate |
| `PORT_SCAN` | `10.0.0.5` | T1046 | 2.0 | 49 | medium / P3 | half-open / connect scan |

Run again with the example allowlist to demonstrate suppression:

```bash
python3 victim/capture.py \
  --pcap /tmp/ids-demo/demo.pcap \
  --db /tmp/ids-demo/ids_allow.db \
  --allowlist victim/allowlist.example.json
```

Expected summary: 3 alerts (the benign `10.0.0.20` DNS_TUNNEL alert is gone)
and 18 suppressed findings recorded in the `suppressions` table. Console shows
one deduplicated `[SUPPRESSED]` line per unique source/category/reason.

FP analysis of the unfiltered run recommends `entropy_thresh = 4.8` (removes
all 18 benign A-record flags while keeping all 30 TXT tunnel queries flagged)
and suggests a `cdn.example.net` allowlist entry.

Useful demo variants:

```bash
# No false-positive noise
python3 tools/gen_demo_pcap.py --out /tmp/ids-demo/demo_clean.pcap --fp-queries 0

# Smaller tunnel
python3 tools/gen_demo_pcap.py --out /tmp/ids-demo/demo_small.pcap --chunks 10

# Generate an allowlist automatically from the analysis
python3 victim/fp_analysis.py --db /tmp/ids-demo/ids.db \
  --out /tmp/ids-demo/fp_analysis.md \
  --write-allowlist /tmp/ids-demo/allowlist.auto.json
```

Note: `fp_analysis.py --write-allowlist` replaces the file by default. Add
`--append-allowlist` to merge with entries already in the file.

## 3. Two-VM lab

Both VMs on the same network (NAT or host-only). Example: attacker
`10.0.0.5`, victim `10.0.0.10`. Copy the `attacker/` directory to the attacker
VM and `victim/`, `tools/` and `docs/` to the victim VM. No packages are needed.

### Victim VM (10.0.0.10)

Terminal 1 - DNS tunnel receiver:

```bash
cd victim
sudo python3 dns_server.py --host 0.0.0.0 --port 53 \
  --domain lab.local --out /tmp/tunnel_data.bin
```

Terminal 2 - IDS:

```bash
cd victim
sudo python3 capture.py --iface eth0 --db ids.db --log alerts.jsonl
# Optional: with allowlist and Splunk HEC
sudo python3 capture.py --iface eth0 --db ids.db --log alerts.jsonl \
  --allowlist allowlist.example.json \
  --splunk-hec https://splunk:8088 --splunk-token <HEC_TOKEN> --splunk-index ids
```

If the victim firewall blocks UDP/53:

```bash
sudo iptables -A INPUT -p udp --dport 53 -j ACCEPT
```

### Attacker VM (10.0.0.5)

```bash
# 1. TCP port scan
sudo python3 scanner.py --target 10.0.0.10 --ports 1-1024 --mode syn
python3 scanner.py --target 10.0.0.10 --ports 22,80,443,8080 --mode connect

# 2. DNS tunnel exfiltration
python3 dns_tunnel.py --server 10.0.0.10 --port 53 \
  --file secret.txt --domain lab.local
python3 dns_tunnel.py --server 10.0.0.10 --port 53 \
  --message "top secret data" --domain lab.local
```

Expected on the victim: `DNS_TUNNEL`, `SYN_FLOOD` and `PORT_SCAN` alerts with
severity, priority, risk and MITRE technique IDs. If the tunnel completes, the
victim writes the recovered file to `/tmp/tunnel_data.bin`.

## 4. Loopback / WSL single-machine live test

WSL and loopback can run the tunnel client and responder on a high UDP port
without root:

```bash
# Terminal 1: responder on 5353
python3 victim/dns_server.py --host 0.0.0.0 --port 5353 \
  --domain lab.local --out /tmp/tunnel_data.bin

# Terminal 2: tunnel client
python3 attacker/dns_tunnel.py --server 127.0.0.1 --port 5353 \
  --message "top secret data" --domain lab.local
```

For live IDS capture of the loopback test, run `capture.py` with sudo on the
active interface (for example `eth0` or `lo`) and target the machine's LAN IP
(for example `172.26.106.184`) rather than `127.0.0.1` if you want realistic
source/destination addresses. Port scans to `127.0.0.1` in connect mode may
not trigger `PORT_SCAN` because all traffic originates from localhost.

## 5. Attacker tool reference

### `attacker/scanner.py`

| Flag | Default | Description |
|---|---|---|
| `--target` | required | target IPv4 address |
| `--ports` | `1-1024` | comma list and/or ranges (`22,80,443`, `1-1024`) |
| `--mode` | `syn` | `connect` (userland sockets) or `syn` (raw sockets, root) |
| `--timeout` | `1.0` | per-port timeout in seconds |
| `--source` | local IP | source IP for raw SYN scans |

### `attacker/dns_tunnel.py`

| Flag | Default | Description |
|---|---|---|
| `--server` | required | DNS server (victim) IP |
| `--port` | `53` | DNS server UDP port |
| `--file` | - | file to exfiltrate (or use `--message`) |
| `--message` | - | inline message to exfiltrate |
| `--domain` | `lab.local` | tunnel base domain |
| `--chunk` | `32` | bytes per DNS query (keep small enough for label limits) |
| `--delay` | `0.02` | seconds between queries |
| `--timeout` | `2.0` | receive timeout |
| `--quiet` | off | suppress progress output |

### `victim/dns_server.py`

| Flag | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | bind address |
| `--port` | `53` | UDP port |
| `--domain` | `lab.local` | expected base domain |
| `--out` | `received_data.bin` | reassembled file path |

## 6. Capture and IDS reference

`victim/capture.py`:

| Flag | Default | Description |
|---|---|---|
| `--pcap` | - | replay a classic pcap (offline mode) |
| `--iface` | `eth0` | live interface (raw socket, root) |
| `--db` | `ids.db` | SQLite database path |
| `--log` | - | append alerts to JSONL file |
| `--webhook` | - | POST each alert as JSON to a URL |
| `--allowlist` | - | JSON allowlist for false-positive suppression |
| `--splunk-hec` | - | Splunk HEC base URL (`https://host:8088`) |
| `--splunk-token` | - | Splunk HEC token (required with `--splunk-hec`) |
| `--splunk-index` | `ids` | Splunk index |
| `--splunk-sourcetype` | `dns_ids:alert` | Splunk sourcetype |
| `--splunk-insecure` | off | skip TLS verification (lab only) |
| `--splunk-dry-run` | - | write HEC envelopes to this file instead of POSTing |
| `--window` | `10.0` | detector sliding window seconds |

Live capture stops with Ctrl-C and prints a packet-kind summary, suppression
count and total alert count.

## 7. Reports and analysis

```bash
# HTML summary report
python3 victim/report.py --db ids.db --out report.html

# Incident investigation reports
python3 victim/incident_report.py --db ids.db --out incidents.html
python3 victim/incident_report.py --db ids.db --out incidents.md --format md
python3 victim/incident_report.py --db ids.db --out p2_incidents.html --min-severity high
python3 victim/incident_report.py --db ids.db --out dns_incidents.html --category DNS_TUNNEL --src 10.0.0.5

# False-positive analysis and tuning
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.md
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.json --format json
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.md \
  --write-allowlist /tmp/allowlist.json --append-allowlist
```

See [INCIDENT_INVESTIGATION.md](INCIDENT_INVESTIGATION.md) and
[FALSE_POSITIVE_ANALYSIS.md](FALSE_POSITIVE_ANALYSIS.md).

## 8. Splunk and Grafana

### Mock Splunk HEC (offline demo)

```bash
# Terminal A
python3 tools/mock_splunk_hec.py --port 8088 --token demo-token \
  --out /tmp/hec_received.jsonl

# Terminal B
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/splunk.db \
  --allowlist victim/allowlist.example.json \
  --splunk-hec http://127.0.0.1:8088 --splunk-token demo-token \
  --splunk-index ids --splunk-sourcetype dns_ids:alert
```

Without a server, write HEC envelopes to a file:

```bash
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/splunk.db \
  --splunk-dry-run /tmp/hec_events.jsonl
```

Full Splunk setup, payload format and SPL searches:
[SPLUNK_INTEGRATION.md](SPLUNK_INTEGRATION.md).

### Grafana

```bash
sudo apt install -y grafana && sudo systemctl start grafana-server
sudo grafana cli plugins install frser-sqlite-datasource
sudo systemctl restart grafana-server
```

1. Open `http://localhost:3000` (default `admin` / `admin`).
2. Connections -> add a `SQLite` datasource pointing at the absolute path of
   `ids.db`.
3. Dashboards -> New -> Import -> upload `victim/grafana_dashboard.json`.

The dashboard shows total/P1-P2 alerts, suppression count, severity pie, alerts
over time, top sources, latest alerts with ATT&CK mapping, ATT&CK coverage,
suppressions and top DNS candidates.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `PermissionError` in `capture.py` live mode | Run with `sudo` or use `--pcap` offline mode. |
| `PermissionError` in `scanner.py --mode syn` | Run as root or switch to `--mode connect`. |
| Tunnel client reports missing acks | Ensure `dns_server.py` is running, firewall allows UDP/53, and `--domain` matches the server. |
| No `PORT_SCAN` alert on loopback | Connect scans to `127.0.0.1` may not match the detector's source/destination expectations; target the VM IP. |
| `--splunk-hec requires --splunk-token` | Provide a token even for the mock collector (for example `demo-token`). |
| Splunk HEC TLS error with self-signed cert | Add `--splunk-insecure` for lab instances. |
| `not a classic pcap file` | Use a classic pcap (not pcapng) generated by `gen_demo_pcap.py` or tcpdump `-w` with classic format. |
| `--allowlist` has no effect | Check `src_ip`, `category`, `qname_suffix` and `max_score`; increase `max_score` if the finding score exceeds it. |

## 10. Cleanup

Runtime artifacts are git-ignored. To reset a local demo:

```bash
rm -f /tmp/demo.pcap /tmp/ids-demo/*.db /tmp/ids-demo/*.jsonl /tmp/ids-demo/*.html
```
