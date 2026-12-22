# Architecture

This document describes the components, data flow, data models and extension
points of `dns-tunnel-ids`.

## 1. High-level design

The lab has two trust zones:

- **Attacker VM** (`attacker/`): generates the two attack classes under test -
  TCP port scanning and DNS tunneling.
- **Victim VM** (`victim/`): captures packets, parses protocols, runs
  detectors, applies rules/allowlists, stores alerts and produces reports.

`tools/` contains offline helpers used for demos, tests and documentation.

```mermaid
flowchart TB
    subgraph A["attacker/"]
        A1["scanner.py"]
        A2["dns_tunnel.py"]
        A3["pktlib.py"]
    end

    subgraph V["victim/"]
        C["capture.py"]
        P["parser.py"]
        PK["pktlib.py"]
        D1["detectors/dns_ids.py"]
        D2["detectors/portscan_ids.py"]
        S["dns_server.py"]
        R["rule_engine.py"]
        M["mitre.py"]
        AL["alert.py"]
        H["splunk_hec.py"]
        DB[("db.py / SQLite")]
        RP["report.py"]
        IR["incident_report.py"]
        FP["fp_analysis.py"]
    end

    subgraph T["tools/"]
        G["gen_demo_pcap.py"]
        MH["mock_splunk_hec.py"]
    end

    A1 -->|"TCP scan"| C
    A2 -->|"TXT DNS queries"| C
    A2 -.->|"UDP/53"| S
    G -->|"pcap"| C
    C --> P --> PK
    P --> D1
    P --> D2
    D1 --> R
    D2 --> R
    R --> M
    R --> AL
    R --> DB
    AL --> H --> MH
    DB --> RP
    DB --> IR
    DB --> FP
```

## 2. Components

| Component | Responsibility |
|---|---|
| `attacker/scanner.py` | Connect scan via `socket.connect`; SYN scan via raw sockets with hand-built IP/TCP headers and checksums. Parses port specs like `22,80,443` or `1-1024`. |
| `attacker/dns_tunnel.py` | Splits a file/message into 32-byte chunks, base32-encodes them and sends TXT queries shaped as `<seq>.<chunk>.<session>.tun.<domain>`. Sends `start` and `end` labels and counts TXT acknowledgements. |
| `victim/capture.py` | Entry point. Reads live frames from an `AF_PACKET` raw socket (root) or replays a classic pcap. Drives parser, detectors, rule engine, alerts, SQLite and optional Splunk HEC. |
| `victim/parser.py` | Converts raw Ethernet payloads into event dicts (`dns_query`, `dns_response`, `syn`, `synack`, `ack`, `rst`, `fin`, etc.). |
| `victim/pktlib.py` | Stdlib protocol helpers: pcap reader, Ethernet/802.1Q, IPv4, TCP, UDP, DNS name decompression (jump limit 32) and DNS response builder. |
| `victim/detectors/dns_ids.py` | Per-source sliding-window DNS tunnel detection (entropy, name/label length, query rate, TXT/ANY, unique names). Returns observation and findings with evidence. |
| `victim/detectors/portscan_ids.py` | Per-source sliding-window SYN flood, half-open port scan and completed-handshake connect scan detection. |
| `victim/dns_server.py` | UDP responder for the tunnel protocol; validates the domain/session, stores chunks by sequence number out of order and writes the reassembled file when an `end` query arrives. |
| `victim/rule_engine.py` | Applies `min_score`, cooldown, allowlist matching, risk/severity/priority classification and ATT&CK enrichment. Returns `(alerts, suppressed)`. |
| `victim/mitre.py` | Category-to-ATT&CK technique/tactic mapping, secondary techniques and recommended actions. |
| `victim/alert.py` | Formats console alerts and fans out to JSONL, HTTP webhook and Splunk HEC. |
| `victim/splunk_hec.py` | Stdlib HTTP Event Collector client with dry-run file mode and optional TLS verification bypass for labs. |
| `victim/db.py` | SQLite schema creation, automatic column migration, inserts and report queries. |
| `victim/report.py` | Static HTML summary report with severity/priority cards, ATT&CK coverage, alert table, suppressions and traffic tables. |
| `victim/incident_report.py` | Groups alerts into incidents and generates HTML/Markdown investigation reports with evidence and recommended actions. |
| `victim/fp_analysis.py` | False-positive candidate detection, entropy threshold simulation, tuning report and allowlist generation. |
| `tools/gen_demo_pcap.py` | Deterministic pcap generator containing benign DNS, deliberate benign high-entropy noise, a DNS tunnel session and a SYN scan. |
| `tools/mock_splunk_hec.py` | Local HTTP endpoint that accepts HEC payloads, enforces an optional token and logs received events. |
| `tools/make_pdf.py` | Stdlib Markdown-to-PDF renderer used for `docs/TECHNICAL_DEEP_DIVE.pdf`. |

## 3. Capture pipeline

1. **Input** - live frames from `AF_PACKET/SOCK_RAW` on `--iface`, or records
   from a classic pcap (`--pcap`). Only IPv4 EtherType `0x0800` payloads are
   passed to the handler; a single 802.1Q tag (`0x8100`) is stripped by
   `parse_eth`.
2. **Parse** - `parser.parse_packet` decodes IPv4, TCP flags and UDP/DNS into a
   flat event (`ts`, `kind`, `src`, `dst`, ports, flags, DNS fields). Malformed
   DNS becomes `dns_malformed` rather than crashing the loop.
3. **Record raw events** - event kinds in
   `{dns_query, dns_response, syn, synack, ack, rst, fin}` are inserted into
   the `packets` table.
4. **Detect** - `dns_query` events go to `DNSIds.analyze`; `syn`, `synack` and
   `ack` events go to `PortScanIds.analyze`. Detectors return:
   - `obs`: telemetry for `dns_queries` or `port_activity` tables;
   - `findings`: scored detections with `category`, `score`, `detail` and a
     structured `evidence` dict.
5. **Evaluate** - `RuleEngine.evaluate(findings)`:
   - drops findings below `min_score`;
   - enforces the per-`(source, category)` cooldown;
   - checks the allowlist (matching `src_ip`, `category`, `qname_suffix` or
     `qname`, and `max_score`); matches become `suppressed`;
   - computes `risk`, `severity`, `priority`;
   - adds MITRE ATT&CK fields;
   - returns `(alerts, suppressed)`.
6. **Emit and store** - alerts are written to console, optional JSONL, optional
   webhook and optional Splunk HEC; both alerts and suppressions are persisted
   in SQLite.

```mermaid
sequenceDiagram
    participant A as attacker/dns_tunnel.py
    participant C as victim/capture.py
    participant D as detectors/dns_ids.py
    participant R as rule_engine.py
    participant DB as SQLite
    participant S as Splunk HEC
    participant REP as reports

    A->>C: DNS TXT queries (chunks)
    C->>D: dns_query events
    D-->>R: finding (score + evidence)
    R->>R: threshold, cooldown, allowlist, risk, severity, ATT&CK
    alt allowlisted
        R-->>DB: suppressions row
    else alert
        R-->>DB: alerts row
        R-->>S: HEC envelope
    end
    DB->>REP: report / incident_report / fp_analysis
```

## 4. Alert data model

Every alert is a Python dict. JSONL, webhook and Splunk HEC receive this dict
(the HEC client wraps it in an envelope).

```json
{
  "ts": 1700000006.55,
  "ts_iso": "2023-11-14T22:13:26.550Z",
  "category": "DNS_TUNNEL",
  "severity": "high",
  "priority": "P2",
  "risk": 78,
  "score": 3.44,
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.10",
  "detail": "entropy=5.08 name_len=82 label_len=56 rate=2 qtype=TXT",
  "evidence": {
    "qname": "0000.R6KCS...GCSA====.ab12cd.tun.lab.local",
    "qtype": "TXT",
    "entropy": 5.077,
    "name_len": 82,
    "label_len": 56,
    "rate": 2,
    "unique_names": 2
  },
  "mitre_id": "T1071.004",
  "mitre_technique": "Application Layer Protocol: DNS",
  "mitre_tactic": "Command and Control",
  "mitre_secondary": [
    {
      "technique_id": "T1048.003",
      "technique": "Exfiltration Over Alternative Protocol",
      "tactic": "Exfiltration"
    }
  ]
}
```

### Suppression record

```json
{
  "ts": 1700000001.9,
  "ts_iso": "2023-11-14T22:13:21.899Z",
  "category": "DNS_TUNNEL",
  "src_ip": "10.0.0.20",
  "dst_ip": "10.0.0.10",
  "score": 2.57,
  "reason": "Known telemetry/CDN endpoint in demo pcap (false positive example)",
  "detail": "entropy=4.34 name_len=48 label_len=32 rate=1 qtype=A"
}
```

## 5. Database schema

`victim/db.py` creates five tables. New alert columns are added automatically
to an existing database via `ALTER TABLE` during initialization.

### `alerts`

| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER PK | autoincrement |
| `ts` | REAL | epoch seconds |
| `time` | TEXT | local time `YYYY-MM-DD HH:MM:SS` |
| `ts_iso` | TEXT | ISO-8601 UTC with milliseconds and `Z` |
| `category` | TEXT | `DNS_TUNNEL`, `PORT_SCAN`, `SYN_FLOOD` |
| `severity` | TEXT | `low`, `medium`, `high`, `critical` |
| `priority` | TEXT | `P4`, `P3`, `P2`, `P1` |
| `risk` | INTEGER | 0-100 |
| `score` | REAL | raw detector score |
| `src_ip`, `dst_ip` | TEXT | investigation pivots |
| `mitre_id`, `mitre_technique`, `mitre_tactic` | TEXT | primary ATT&CK mapping |
| `evidence` | TEXT | JSON blob of structured evidence |
| `detail` | TEXT | human-readable explanation |

### `suppressions`

`id, ts, time, ts_iso, category, src_ip, dst_ip, score, reason, detail`.
Every allowlist-matched finding is stored here for FP tuning and audit.

### `dns_queries`

`id, ts, time, src_ip, qname, qtype, entropy, name_len`. Telemetry for every
observed DNS query, used by FP analysis and reports.

### `port_activity`

`id, ts, time, src_ip, dst_port, flags`. Telemetry for SYN observations and
completed TCP handshakes.

### `packets`

`id, ts, time, kind, src_ip, dst_ip, dst_port`. Coarse event log for packet
mix/top-source statistics.

## 6. Attacker protocol details

### Port scanner (`attacker/scanner.py`)

- `--mode connect` uses normal TCP sockets and classifies `open`, `closed`,
  `filtered` or `error`.
- `--mode syn` crafts raw SYN packets (`IP_HDRINCL`) with computed IP/TCP
  checksums and reads raw TCP replies. SYN-ACK means open, RST means closed,
  timeout means filtered. Requires root.
- `--ports` accepts comma lists and ranges.

### DNS tunnel (`attacker/dns_tunnel.py`)

- Splits data into `--chunk` bytes (default 32, limited by DNS label size).
- Each chunk is base32 encoded inside a query label.
- Sequence:
  1. `start.<sid>.<chunk_count>.tun.<domain>` (TXT query)
  2. `%04d.<base32_chunk>.<sid>.tun.<domain>` for each chunk
  3. `end.<sid>.tun.<domain>`
- `victim/dns_server.py` responds with TXT answers (`ready N`, `ack NNNN`),
  collects chunks in `TunnelSession.chunks[seq]`, and writes the joined bytes
  to `--out` when it sees `end`. The domain/session are validated to keep the
  jump-decompression and label sizes bounded.

## 7. Extension points

- **New detector**: add a module under `victim/detectors/`, return findings
  with `category`, `score`, `detail` and `evidence`, then register thresholds in
  `DEFAULT_RULES` and impact in `CATEGORY_IMPACT` (`victim/rule_engine.py`).
  Add an ATT&CK entry in `victim/mitre.py`.
- **New alert channel**: extend `alert.emit` or add an integration client like
  `splunk_hec.py`. Keep failures non-fatal to the capture loop.
- **New persistence**: add a table in `db.SCHEMA`, an insert method and report
  queries. Add migration columns to `MIGRATION_COLUMNS` when altering
  `alerts`.
- **New report**: read from `DB` and follow the existing `report.py` /
  `incident_report.py` patterns (HTML and/or Markdown; CLI `--db`, `--out`).
- **New input**: pcap replay and live sniffing are isolated in `capture.py`;
  an alternative source only needs to yield `(ts, ethernet_frame)` pairs.
