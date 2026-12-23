HEAD
# SOC Based Network_recon_threat_Detection_Lab

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib--only-2ea44f)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20WSL-lightgrey)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency, two-VM intrusion detection lab written in pure Python 3.
It includes attacker-side tools (a TCP port scanner and a DNS tunneling client)
and a victim-side IDS that detects DNS tunneling, SYN floods and port scans,
classifies alerts by risk/severity/priority, maps them to MITRE ATT&CK, stores
them in SQLite, and drives SOC workflows: incident investigation reports,
Splunk HEC integration, false-positive tuning and Splunk/Grafana dashboards.

> Built as a defensive security portfolio project. Use only in your own lab.

## Contents

- [Why this project](#why-this-project)
- [Feature highlights](#feature-highlights)
- [Architecture](#architecture)
- [Detection coverage](#detection-coverage)
- [Quick start: single-machine demo](#quick-start-single-machine-demo)
- [Two-VM lab](#two-vm-lab)
- [SOC workflow demo](#soc-workflow-demo)
- [Splunk and Grafana](#splunk-and-grafana)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Validation](#validation)
- [Design notes and limitations](#design-notes-and-limitations)
- [Roadmap](#roadmap)
- [Legal and ethical use](#legal-and-ethical-use)
- [License](#license)

## Why this project

DNS tunneling is a real command-and-control and exfiltration technique: most
networks allow outbound UDP/53, so encoded data can blend into DNS traffic.
Port scanning is the reconnaissance step of the attack kill chain. This lab
demonstrates both sides end to end:

- **Red side**: exfiltrate a file or message as base32 TXT DNS queries, and
  perform connect or raw SYN TCP scans.
- **Blue side**: sniff live traffic or replay a pcap, parse packets with
  hand-written `struct` parsers, detect both attack classes with explainable
  scoring, and turn findings into prioritised, investigable alerts.

Everything is standard-library Python: no Scapy, no Flask, no third-party
packages, no build step.

## Feature highlights

| Capability | What it demonstrates | Where it lives |
|---|---|---|
| Alert severity classification | Deterministic risk score (0-100), severity (`low` to `critical`) and priority (`P4` to `P1`) for alert triage | `victim/rule_engine.py` |
| Timestamp and source IP in alerts | Local time + ISO-8601 UTC (`ts_iso`), `src_ip`, `dst_ip` in every channel and report for event investigation | `victim/rule_engine.py`, `victim/alert.py`, `victim/db.py` |
| MITRE ATT&CK mapping | Category-to-technique/tactic mapping with secondary techniques and recommended responder actions | `victim/mitre.py` |
| Incident investigation reports | SOC-style HTML/Markdown reports with grouped incidents, timeline, correlated evidence, ATT&CK mapping, actions and analyst notes | `victim/incident_report.py` |
| Splunk integration | HTTP Event Collector client, dry-run mode, local mock collector, `props.conf`/`inputs.conf`/`savedsearches.conf` and Simple XML dashboard | `victim/splunk_hec.py`, `victim/splunk/`, `tools/mock_splunk_hec.py` |
| False-positive analysis | Benign-suffix and low-confidence FP candidates, entropy threshold simulation, suggested allowlists, bounded suppression with audit trail | `victim/fp_analysis.py`, `victim/rule_engine.py` |
| Explainable detection | Shannon entropy, name/label length, per-source query rate, TXT/ANY usage, unique ports, completed handshakes, structured evidence | `victim/detectors/` |
| Zero-dependency lab | Hand-written packet crafting/parsing, pcap read/write, SQLite, HTML reports and PDF generator, all stdlib | `attacker/`, `victim/`, `tools/` |

## Architecture

```mermaid
flowchart LR
    subgraph ATTACKER["Attacker VM (lab only)"]
        SC["scanner.py<br/>connect / SYN port scan"]
        DT["dns_tunnel.py<br/>DNS TXT exfiltration"]
    end

    subgraph VICTIM["Victim VM"]
        CAP["capture.py<br/>live AF_PACKET or pcap replay"]
        PAR["parser.py<br/>Ethernet / IPv4 / TCP / UDP / DNS"]
        DNSIDS["detectors/dns_ids.py<br/>entropy, length, rate, qtype"]
        PSIDS["detectors/portscan_ids.py<br/>SYN rate, unique ports, handshakes"]
        DSERV["dns_server.py<br/>UDP/53 tunnel responder"]
        RULE["rule_engine.py<br/>thresholds + cooldown + risk/severity/priority<br/>+ allowlist suppression"]
        MITRE["mitre.py<br/>ATT&CK mapping + actions"]
        ALERT["alert.py<br/>console / JSONL / webhook / Splunk HEC"]
        DB[("SQLite<br/>alerts, suppressions,<br/>dns_queries, port_activity, packets")]
        OUT["report.py<br/>incident_report.py<br/>fp_analysis.py<br/>Grafana dashboard"]
    end

    HEC[("Splunk HEC<br/>or mock collector")]

    SC -->|"TCP packets"| CAP
    DT -->|"DNS queries"| CAP
    DT -.->|"UDP/53"| DSERV
    CAP --> PAR
    PAR --> DNSIDS
    PAR --> PSIDS
    DNSIDS -->|"findings + evidence"| RULE
    PSIDS -->|"findings + evidence"| RULE
    RULE --> MITRE
    RULE --> ALERT
    RULE --> DB
    ALERT -.->|"suppressed findings"| DB
    ALERT -.->|"HEC events"| HEC
    DB --> OUT
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component details, the
alert JSON schema and the database schema.

## Detection coverage

| Category | Detection logic | MITRE ATT&CK | Risk and priority |
|---|---|---|---|
| `DNS_TUNNEL` | Shannon entropy of qname >= 4.2, qname length >= 40, longest label >= 30, query rate >= 15 per 10s window, TXT/ANY qtype, >= 25 unique names | **T1071.004** Application Layer Protocol: DNS (Command and Control) + T1048.003 Exfiltration Over Alternative Protocol | Impact weight 1.0 |
| `PORT_SCAN` | >= 20 unique SYN destination ports in window (half-open scan) or >= 8 completed SYN/SYN-ACK/ACK handshakes (connect scan) | **T1046** Network Service Discovery (Discovery) + T1595.001 Active Scanning | Impact weight 0.7 |
| `SYN_FLOOD` | >= 20 SYN packets from one source in the 10s window | **T1498.001** Direct Network Flood (Impact) + T1046 | Impact weight 0.85 |

Risk and priority model:

```text
risk     = round(min(score, 5) / 5 * 70 + category_impact * 30)   # 0-100
severity = critical (>=85) | high (>=70) | medium (>=45) | low
priority = P1 critical | P2 high | P3 medium | P4 low
```

Default alert threshold is `min_score >= 2.0` with a 30-second per
`(source IP, category)` cooldown. See [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md)
and [docs/MITRE_ATTACK_MAPPING.md](docs/MITRE_ATTACK_MAPPING.md).

## Quick start: single-machine demo

No VMs, no root, no packages required. Run from the repository root:

```bash
# 1. Generate a deterministic demo pcap:
#    3 benign DNS lookups, 18 benign high-entropy CDN queries,
#    32 tunnel queries (30 chunks), 47-port SYN scan, 3 trailing DNS lookups
python3 tools/gen_demo_pcap.py --out /tmp/demo.pcap

# 2. Run the IDS against the pcap (writes SQLite, JSONL alerts and HEC dry-run)
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo.db \
  --log /tmp/alerts.jsonl --splunk-dry-run /tmp/hec.jsonl

# 3. Produce reports
python3 victim/report.py --db /tmp/demo.db --out /tmp/report.html
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.html
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.md --format md
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.md
```

Sample console output (timestamps depend on the deterministic pcap):

```text
[ALERT][2023-11-14 22:13:21/2023-11-14T22:13:21.899Z][P3/medium][DNS_TUNNEL][T1071.004] risk=66 score=2.57 src=10.0.0.20 dst=10.0.0.10 : entropy=4.34 name_len=48 label_len=32 rate=1 qtype=A
[ALERT][2023-11-14 22:13:26/2023-11-14T22:13:26.550Z][P2/high][DNS_TUNNEL][T1071.004] risk=78 score=3.44 src=10.0.0.5 dst=10.0.0.10 : entropy=5.08 name_len=82 label_len=56 rate=2 qtype=TXT
[ALERT][2023-11-14 22:13:31/2023-11-14T22:13:31.095Z][P3/medium][SYN_FLOOD][T1498.001] risk=54 score=2.0 src=10.0.0.5 dst=10.0.0.10 : 40 SYNs in 10s
[ALERT][2023-11-14 22:13:31/2023-11-14T22:13:31.095Z][P3/medium][PORT_SCAN][T1046] risk=49 score=2.0 src=10.0.0.5 dst=10.0.0.10 : 40 unique ports probed (half-open/stealth scan)
```

The first alert is a deliberate false positive from `10.0.0.20`
(`*.cdn.example.net` noisy telemetry). Suppress it with the example allowlist:

```bash
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo_allow.db \
  --allowlist victim/allowlist.example.json
# Summary: 3 alerts, 18 suppressed findings (1 unique allowlist rule)
```

The same demo against a live victim uses the DNS responder and attacker tools;
see [Two-VM lab](#two-vm-lab) and [docs/USAGE.md](docs/USAGE.md).

## Two-VM lab

Both VMs on the same network (NAT or host-only). Example: attacker `10.0.0.5`,
victim `10.0.0.10`. Copy `attacker/` to the attacker VM and `victim/` plus
`tools/` to the victim VM. No installation is needed.

```bash
# Victim (10.0.0.10, root)
sudo python3 victim/dns_server.py --host 0.0.0.0 --port 53 \
  --domain lab.local --out /tmp/tunnel_data.bin
sudo python3 victim/capture.py --iface eth0 --db ids.db --log alerts.jsonl

# Attacker (10.0.0.5)
sudo python3 attacker/scanner.py --target 10.0.0.10 --ports 1-1024 --mode syn
python3 attacker/dns_tunnel.py --server 10.0.0.10 --port 53 \
  --file secret.txt --domain lab.local
```

If a firewall is active on the victim, allow DNS:
`sudo iptables -A INPUT -p udp --dport 53 -j ACCEPT`. Full setup, WSL loopback
notes and troubleshooting are in [docs/USAGE.md](docs/USAGE.md).

## SOC workflow demo

```bash
# Incident investigation report (HTML or Markdown, optional filters)
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.html
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/high.md \
  --format md --min-severity high --src 10.0.0.5 --category DNS_TUNNEL

# False-positive analysis and tuning
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.md
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.json \
  --format json
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.md \
  --write-allowlist /tmp/allowlist.json

# Splunk HEC offline demo: mock collector + live capture
python3 tools/mock_splunk_hec.py --port 8088 --token demo-token &
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/splunk.db \
  --allowlist victim/allowlist.example.json \
  --splunk-hec http://127.0.0.1:8088 --splunk-token demo-token \
  --splunk-index ids --splunk-sourcetype dns_ids:alert
```

The FP analyzer recommends an entropy threshold of **4.8** for the demo mix
(removes all 18 benign A-record flags while keeping all 30 TXT tunnel queries)
and suggests a `cdn.example.net` allowlist entry. Details:
[docs/SOC_WORKFLOW.md](docs/SOC_WORKFLOW.md),
[docs/INCIDENT_INVESTIGATION.md](docs/INCIDENT_INVESTIGATION.md),
[docs/FALSE_POSITIVE_ANALYSIS.md](docs/FALSE_POSITIVE_ANALYSIS.md).

## Splunk and Grafana

**Splunk**: `capture.py` can send each alert as an HTTP Event Collector envelope
(`time`, `host`, `source`, `sourcetype`, `index`, `event`) via
`--splunk-hec`, `--splunk-token` and `--splunk-index`. Offline testing works
through `--splunk-dry-run <file>` or `tools/mock_splunk_hec.py`. Ready-to-use
configs are in `victim/splunk/`:

| File | Purpose |
|---|---|
| `props.conf` | JSON extraction, timestamp parsing and field aliases for `dns_ids:alert` |
| `inputs.conf` | Universal Forwarder example monitoring `alerts.jsonl` |
| `savedsearches.conf` | P1/P2 triage queue, severity/priority breakdown, ATT&CK coverage, DNS tunnel/port scan sources, FP watchlist, incident timeline |
| `ids_dashboard.xml` | Simple XML dashboard with severity filter, stat panels, ATT&CK coverage, triage queue and recent alerts |

**Grafana**: `victim/grafana_dashboard.json` works with the SQLite datasource
plugin (`frser-sqlite-datasource`) and includes total/P1-P2 alerts, suppression
count, severity pie, alerts over time, top sources, MITRE coverage, suppression
table and DNS candidates. Setup instructions are in
[docs/SPLUNK_INTEGRATION.md](docs/SPLUNK_INTEGRATION.md) and
[docs/USAGE.md](docs/USAGE.md).

## Project structure

```text
dns-tunnel-ids/
├── README.md
├── LICENSE
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── .gitignore
├── attacker/
│   ├── dns_tunnel.py          # DNS exfiltration client (TXT queries)
│   ├── scanner.py             # connect / raw SYN TCP port scanner
│   ├── pktlib.py              # packet crafting/parsing for attacker tools
│   └── pktlib_shared.py
├── victim/
│   ├── capture.py             # live sniff or pcap replay + pipeline
│   ├── parser.py              # packet -> event parser
│   ├── pktlib.py              # stdlib packet/DNS parsing helpers
│   ├── detectors/
│   │   ├── dns_ids.py         # DNS tunnel detector
│   │   └── portscan_ids.py    # port scan / SYN flood detector
│   ├── rule_engine.py         # thresholds, cooldown, risk, allowlist
│   ├── mitre.py               # ATT&CK mapping and actions
│   ├── alert.py               # console / JSONL / webhook / Splunk HEC
│   ├── splunk_hec.py          # stdlib HEC client
│   ├── db.py                  # SQLite schema, migration, queries
│   ├── report.py              # HTML summary report
│   ├── incident_report.py     # SOC incident investigation reports
│   ├── fp_analysis.py         # false-positive analysis + tuning
│   ├── allowlist.example.json # demo allowlist
│   ├── dns_server.py          # tunnel receiver / reassembler
│   ├── grafana_dashboard.json # Grafana dashboard
│   └── splunk/
│       ├── props.conf
│       ├── inputs.conf
│       ├── savedsearches.conf
│       └── ids_dashboard.xml
├── tools/
│   ├── gen_demo_pcap.py       # deterministic attack + FP pcap generator
│   ├── mock_splunk_hec.py     # local mock Splunk HEC endpoint
│   └── make_pdf.py            # stdlib Markdown -> PDF renderer
└── docs/
    ├── ARCHITECTURE.md
    ├── DETECTION_ENGINE.md
    ├── MITRE_ATTACK_MAPPING.md
    ├── USAGE.md
    ├── SOC_WORKFLOW.md
    ├── INCIDENT_INVESTIGATION.md
    ├── SPLUNK_INTEGRATION.md
    ├── FALSE_POSITIVE_ANALYSIS.md
    ├── TESTING_AND_DEMO.md
    ├── TECHNICAL_DEEP_DIVE.md
    ├── TECHNICAL_DEEP_DIVE.pdf
    └── ROADMAP.md
```

## Documentation

| Document | What it covers |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flow, packet pipeline, alert schema, SQLite schema, extension points |
| [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) | Detector features and scoring, rule engine, risk/severity/priority model, cooldown, tuning knobs |
| [docs/MITRE_ATTACK_MAPPING.md](docs/MITRE_ATTACK_MAPPING.md) | ATT&CK mappings, secondary techniques, responder actions |
| [docs/USAGE.md](docs/USAGE.md) | Single-machine demo, two-VM lab, live capture, loopback, firewall, Splunk, Grafana, reports |
| [docs/SOC_WORKFLOW.md](docs/SOC_WORKFLOW.md) | End-to-end SOC flow from raw packet to prioritised alert, incident report, SIEM and tuning |
| [docs/INCIDENT_INVESTIGATION.md](docs/INCIDENT_INVESTIGATION.md) | Incident grouping, report format, evidence gathering, analyst workflow |
| [docs/SPLUNK_INTEGRATION.md](docs/SPLUNK_INTEGRATION.md) | HEC payload format, CLI flags, Splunk app files, SPL queries, mock collector, troubleshooting |
| [docs/FALSE_POSITIVE_ANALYSIS.md](docs/FALSE_POSITIVE_ANALYSIS.md) | FP candidate heuristics, entropy simulation, allowlist schema, tuning workflow |
| [docs/TESTING_AND_DEMO.md](docs/TESTING_AND_DEMO.md) | Demo pcap contents, expected results, smoke tests, troubleshooting |
| [docs/TECHNICAL_DEEP_DIVE.md](docs/TECHNICAL_DEEP_DIVE.md) | Design decisions, implementation details and Q&A (PDF: `TECHNICAL_DEEP_DIVE.pdf`) |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Planned improvements and research ideas |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow, checks and contribution rules |
| [SECURITY.md](SECURITY.md) | Lab safety, vulnerability reporting and secret handling |

## Validation

Verified with Python 3.14 on Linux (WSL) using the deterministic demo pcap:

- `gen_demo_pcap.py`: 211 packets (30 tunnel chunks, 47-port scan, 18 benign
  FP queries).
- `capture.py`: 4 alerts (`DNS_TUNNEL` x2, `SYN_FLOOD`, `PORT_SCAN`), JSONL log
  and 4 HEC dry-run envelopes written.
- With `--allowlist victim/allowlist.example.json`: 3 alerts and 18 recorded
  suppressions.
- `report.py`, `incident_report.py` (HTML and Markdown) and `fp_analysis.py`
  (Markdown and JSON) all generate successfully; FP analysis recommends entropy
  threshold 4.8 and produces one allowlist suggestion.
- `mock_splunk_hec.py` received 3 events from an allowlisted capture run with
  correct `sourcetype`, `index`, `host` and ATT&CK fields.
- Legacy database migration verified: an old `alerts` table is upgraded in
  place with the new columns.

Reproduce everything with [docs/TESTING_AND_DEMO.md](docs/TESTING_AND_DEMO.md).

## Design notes and limitations

- **Explainable, not ML**: detection is threshold/statistical, which makes it
  deterministic and tunable. High-entropy legitimate domains (CDNs, telemetry)
  can trigger false positives and slow/small tunnels can evade entropy checks.
  The FP analysis + allowlist workflow is the operational mitigation.
- **No third-party packages**: parsers, packet crafting, pcap I/O, HEC client,
  HTML and PDF generation use only the Python standard library.
- **IPv4/Ethernet only** for live capture; no TCP stream reassembly.
- **Single-threaded** per-source state; designed for lab/demo scale, not
  line-rate production traffic.
- **Best-effort delivery**: webhook and HEC calls are synchronous and failures
  are logged without retry.
- The tunnel client/server implement a simple lab protocol (base32 chunks,
  start/data/end session labels) with no encryption or authentication.

More detail is in [docs/ROADMAP.md](docs/ROADMAP.md) and
[docs/TECHNICAL_DEEP_DIVE.md](docs/TECHNICAL_DEEP_DIVE.md).

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). Highlights: automated unit/smoke test
suite, IPv6 and VLAN-aware parsing, TCP reassembly, per-domain entropy
baselines, Sigma rule export, richer Splunk app packaging and asynchronous
alert delivery.

## Legal and ethical use

This repository is for education and authorised defensive testing only.
Running the scanner, DNS tunnel client or packet capture against systems or
networks without explicit permission may be illegal and violates this project's
intended use. You are responsible for complying with all applicable laws and
policies. See [SECURITY.md](SECURITY.md).

## License

MIT License. See [LICENSE](LICENSE).

# SOC-Network_threat-Detection_Lab
SOC-focused Python IDS lab detecting DNS tunneling, port scans and SYN floods with MITRE ATT&amp;CK mapping, Splunk HEC integration, incident reports and false-positive analysis.
 origin/main
