# Testing and Demo

This document defines the deterministic demo, expected results and manual
verification steps. The project currently relies on documented smoke tests
rather than a pytest suite; adding automated tests is on the roadmap.

Run all commands from the repository root.

## 1. Demo pcap contents

`tools/gen_demo_pcap.py` creates a classic pcap with fixed timestamps (base
`1700000000.0`) and seeded randomness, so results are reproducible across runs.

Default output (`--chunks 30 --fp-queries 18`):

| Element | Count | Source -> destination | Purpose |
|---|---|---|---|
| Normal DNS queries + responses | 3 + 3 | `192.168.1.1` -> `10.0.0.10` | baseline normal traffic |
| Benign high-entropy CDN queries | 18 | `10.0.0.20` -> `10.0.0.10` | deliberate DNS_TUNNEL false positive (`*.cdn.example.net`) |
| DNS tunnel start/end | 2 | `10.0.0.5` -> `10.0.0.10` | tunnel session framing (TXT) |
| DNS tunnel data chunks | 30 | `10.0.0.5` -> `10.0.0.10` | base32 exfiltration chunks (TXT) |
| SYN scan probes | 47 | `10.0.0.5` -> `10.0.0.10` | ports 1-40 plus 3306, 5432, 6379, 8000, 8080, 8443, 9000 |
| Open-port handshakes | 8 SYN-ACK + 8 ACK | `10.0.0.10` <-> `10.0.0.5` | connect-scan handshake correlation |
| Closed-port replies | 39 RST | `10.0.0.10` -> `10.0.0.5` | scan realism |
| Trailing normal DNS | 3 | `192.168.1.1` -> `10.0.0.10` | post-attack baseline |
| Total packets written | 211 | - | - |

Flags:

```bash
python3 tools/gen_demo_pcap.py --out /tmp/demo.pcap
python3 tools/gen_demo_pcap.py --out /tmp/demo_clean.pcap --fp-queries 0
python3 tools/gen_demo_pcap.py --out /tmp/demo_small.pcap --chunks 10
```

## 2. Full smoke test

```bash
mkdir -p /tmp/ids-test
python3 tools/gen_demo_pcap.py --out /tmp/ids-test/demo.pcap

python3 victim/capture.py --pcap /tmp/ids-test/demo.pcap \
  --db /tmp/ids-test/ids.db \
  --log /tmp/ids-test/alerts.jsonl \
  --splunk-dry-run /tmp/ids-test/hec.jsonl

python3 victim/report.py --db /tmp/ids-test/ids.db --out /tmp/ids-test/report.html
python3 victim/incident_report.py --db /tmp/ids-test/ids.db --out /tmp/ids-test/incidents.html
python3 victim/incident_report.py --db /tmp/ids-test/ids.db --out /tmp/ids-test/incidents.md --format md
python3 victim/fp_analysis.py --db /tmp/ids-test/ids.db --out /tmp/ids-test/fp_analysis.md
python3 victim/fp_analysis.py --db /tmp/ids-test/ids.db --out /tmp/ids-test/fp_analysis.json --format json
```

Expected capture summary:

```text
[*] summary (0.0s):
    ack            8
    dns_query      56
    dns_response   53
    rst            39
    syn            47
    synack          8
[+] suppressed by allowlist: 0 finding(s), 0 unique rule match(es)
[+] done. DB: /tmp/ids-test/ids.db | alerts: 4
```

Expected alerts:

| # | Category | Source | Score | Risk | Severity / priority | MITRE |
|---|---|---|---|---|---|---|
| 1 | `DNS_TUNNEL` | `10.0.0.20` | 2.57 | 66 | medium / P3 | T1071.004 |
| 2 | `DNS_TUNNEL` | `10.0.0.5` | 3.44 | 78 | high / P2 | T1071.004 |
| 3 | `SYN_FLOOD` | `10.0.0.5` | 2.0 | 54 | medium / P3 | T1498.001 |
| 4 | `PORT_SCAN` | `10.0.0.5` | 2.0 | 49 | medium / P3 | T1046 |

Note: detector windows are based on event timestamps, not wall-clock time, so
replaying historical pcaps still produces alerts. Cooldowns are per
`(source, category)` and last 30 simulated seconds.

Expected generated files:

| File | Expected |
|---|---|
| `alerts.jsonl` | 4 JSON alert lines |
| `hec.jsonl` | 4 HEC envelope lines (`sourcetype=dns_ids:alert`, default `index=ids`, `host` = source IP) |
| `report.html` | contains MITRE ATT&CK coverage, severity/priority cards, alerts and suppressions sections |
| `incidents.html` / `incidents.md` | 4 incidents (`INC-20231114-001` ... `004`) |
| `fp_analysis.md` / `.json` | 1 candidate group, 1 allowlist suggestion, recommended entropy 4.8 |
| `ids.db` | 4 alerts, 0 suppressions, 56 DNS queries |

## 3. Allowlist suppression test

```bash
python3 victim/capture.py --pcap /tmp/ids-test/demo.pcap \
  --db /tmp/ids-test/ids_allow.db \
  --allowlist victim/allowlist.example.json
```

Expected:

- 3 alerts: tunnel `DNS_TUNNEL` (10.0.0.5), `SYN_FLOOD`, `PORT_SCAN`.
- 18 suppressed findings recorded (the 18 `*.cdn.example.net` queries from
  `10.0.0.20`), 1 unique rule match printed on console.
- The benign `DNS_TUNNEL` alert from `10.0.0.20` is absent.

Verify suppression persistence:

```bash
python3 victim/fp_analysis.py --db /tmp/ids-test/ids_allow.db \
  --out /tmp/ids-test/fp_allow.md
# Summary shows: Alerts analyzed: 3, Stored allowlist suppressions: 18
```

## 4. Splunk HEC mock test

```bash
# Terminal A
python3 tools/mock_splunk_hec.py --port 8088 --token demo-token \
  --out /tmp/ids-test/hec_received.jsonl

# Terminal B
python3 victim/capture.py --pcap /tmp/ids-test/demo.pcap \
  --db /tmp/ids-test/ids_splunk.db \
  --allowlist victim/allowlist.example.json \
  --splunk-hec http://127.0.0.1:8088 --splunk-token demo-token \
  --splunk-index ids --splunk-sourcetype dns_ids:alert
```

Expected on the mock server: three summary lines (`DNS_TUNNEL` high/P2,
`SYN_FLOOD` medium/P3, `PORT_SCAN` medium/P3), `/tmp/ids-test/hec_received.jsonl`
has 3 envelopes. Each envelope has `time`, `host` (= source IP), `source`,
`sourcetype`, `index` and the full `event` object with `ts_iso`, `priority`,
`risk`, `evidence`, MITRE fields.

Failure-path checks:

```bash
# Missing token should exit with argparse error
python3 victim/capture.py --pcap /tmp/ids-test/demo.pcap --db /tmp/x.db \
  --splunk-hec http://127.0.0.1:8088
# Wrong token against mock server logs [splunk HEC failed: HTTP Error 401]
```

## 5. Legacy database migration test

Create an old-schema database (without `priority`, `risk`, `mitre_*`, `ts_iso`,
`evidence` columns) and run the tools:

```python
import sqlite3
c = sqlite3.connect('/tmp/ids-test/old.db')
c.executescript("""
CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, time TEXT,
  category TEXT, severity TEXT, score REAL, src_ip TEXT, dst_ip TEXT, detail TEXT);
CREATE TABLE dns_queries (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, time TEXT,
  src_ip TEXT, qname TEXT, qtype TEXT, entropy REAL, name_len INTEGER);
CREATE TABLE port_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, time TEXT,
  src_ip TEXT, dst_port INTEGER, flags TEXT);
CREATE TABLE packets (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, time TEXT,
  kind TEXT, src_ip TEXT, dst_ip TEXT, dst_port INTEGER);
INSERT INTO alerts (ts, time, category, severity, score, src_ip, dst_ip, detail)
VALUES (1700000000, '2023-11-14 22:13:20', 'DNS_TUNNEL', 'high', 3.5,
        '10.0.0.5', '10.0.0.10', 'legacy alert');
""")
c.commit()
c.close()
```

Then:

```bash
python3 victim/report.py --db /tmp/ids-test/old.db --out /tmp/ids-test/old_report.html
python3 victim/incident_report.py --db /tmp/ids-test/old.db --out /tmp/ids-test/old_incidents.html
python3 victim/fp_analysis.py --db /tmp/ids-test/old.db --out /tmp/ids-test/old_fp.md
```

Expected: all commands succeed; `PRAGMA table_info(alerts)` shows the added
columns. Legacy rows are normalized with defaults when read by reports.

## 6. Syntax check

```bash
python3 -m compileall -q attacker victim tools
```

## 7. Acceptance checklist

| Check | Expected |
|---|---|
| Demo pcap generation | 211 packets, 30 chunks, 47-port scan, 18 FP queries |
| Default capture | 4 alerts, 0 suppressions |
| Allowlist capture | 3 alerts, 18 suppressions, 1 unique rule |
| Alert fields | `ts_iso`, `src_ip`, `dst_ip`, `priority`, `risk`, MITRE ID/technique/tactic, evidence |
| `report.html` | severity/priority cards, ATT&CK coverage, suppressions section |
| `incidents.html` / `.md` | 4 incidents with timeline, evidence, actions, notes |
| `fp_analysis.md` | 1 candidate, 1 suggestion, recommended entropy 4.8 |
| HEC mock | 3 events received with correct host/sourcetype/index/MITRE fields |
| Dry-run HEC | 4 envelopes in JSONL |
| Legacy migration | existing DB opens and reports work |
| Compile check | no syntax errors |

## 8. Known non-determinism

- Detector timing uses packet timestamps, so replaying the same pcap yields the
  same alerts. Live capture results depend on real traffic and system clock.
- `gen_demo_pcap.py` uses `os.urandom` for tunnel payload bytes; the payload is
  random every run, but the entropy/length features remain stable enough to
  produce the same alert set (verified across runs; exact entropy decimals may
  vary slightly).
- Splunk/Grafana UI rendering depends on product versions.
