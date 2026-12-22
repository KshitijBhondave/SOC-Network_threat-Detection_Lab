# SOC Workflow

This document explains how a raw packet becomes a prioritised alert, an
investigation report, a SIEM event and a tuning decision in this project. It is
the end-to-end story for the SOC-oriented features.

```mermaid
flowchart LR
    P["Packet / pcap"] --> D["Detectors<br/>score + evidence"]
    D --> R["Rule engine<br/>threshold + cooldown"]
    R --> A["Allowlist lookup"]
    A -->|match| S["suppressions table"]
    A -->|no match| C["Risk 0-100<br/>severity + priority"]
    C --> M["MITRE ATT&CK<br/>technique + tactic"]
    M --> AL["Alert<br/>console / JSONL / webhook / HEC"]
    AL --> DB[("SQLite")]
    S --> DB
    DB --> RPT["HTML report"]
    DB --> INC["Incident reports"]
    DB --> FP["FP analysis + tuning"]
    AL --> SIEM["Splunk"]
```

## 1. Alert severity classification and prioritisation

The detector outputs a **score** between roughly 1.5 and 5.0. The rule engine
turns it into a triage decision:

```text
risk     = round(min(score, 5) / 5 * 70 + category_impact * 30)   # 0-100
severity = critical (risk >= 85) | high (>= 70) | medium (>= 45) | low
priority = P1 critical | P2 high | P3 medium | P4 low
```

Category impact captures business/threat context:

| Category | Impact | Rationale |
|---|---|---|
| `DNS_TUNNEL` | 1.00 | Potential data exfiltration and C2 channel |
| `SYN_FLOOD` | 0.85 | Availability impact on a service |
| `PORT_SCAN` | 0.70 | Reconnaissance, usually lower urgency alone |

Example calculations:

| Category | Score | Risk | Severity / priority |
|---|---|---|---|
| `DNS_TUNNEL` | 2.57 | 66 | medium / P3 |
| `DNS_TUNNEL` | 3.44 | 78 | high / P2 |
| `SYN_FLOOD` | 2.00 | 54 | medium / P3 |
| `PORT_SCAN` | 2.00 | 49 | medium / P3 |

Prioritisation surfaces in every consumer: console prefix `[P2/high]`, JSONL
fields `priority`/`severity`/`risk`, SQLite columns, report cards, incident
filters (`--min-severity`), Splunk P1/P2 triage search and Grafana stat panels.

## 2. Timestamp and source IP in alerts

Every alert includes enough context to reconstruct events and pivot across
sources:

| Field | Example | Purpose |
|---|---|---|
| `ts` | `1700000006.55` | machine-friendly epoch seconds (Splunk `time`) |
| `time` | `2023-11-14 22:13:26` | local human-readable time stored in SQLite |
| `ts_iso` | `2023-11-14T22:13:26.550Z` | unambiguous UTC ISO-8601 for timelines |
| `src_ip` | `10.0.0.5` | attacker/source pivot; Splunk `host` field |
| `dst_ip` | `10.0.0.10` | victim/destination pivot |
| `category` | `DNS_TUNNEL` | detection type |
| `detail` | `entropy=5.08 name_len=82 ...` | human explanation |
| `evidence` | structured JSON | raw qname/qtype/entropy or ports/counts |

These fields appear in:

- console alert prefix and body,
- JSONL log (`--log`),
- webhook POST body (`--webhook`),
- Splunk HEC `event` object (and `host` = `src_ip`),
- SQLite `alerts` table,
- HTML report, incident reports and Grafana panels.

Incident reports use `ts` to group alerts by time gap and print UTC start/end
timestamps. Splunk `props.conf` parses `ts_iso` as the event timestamp.

## 3. MITRE ATT&CK mapping

`victim/mitre.py` enriches each alert with:

- `mitre_id` - primary technique ID,
- `mitre_technique` - primary technique name,
- `mitre_tactic` - primary tactic,
- `mitre_secondary` - list of additional technique/tactic pairs.

| Category | Primary | Secondary |
|---|---|---|
| `DNS_TUNNEL` | T1071.004 Application Layer Protocol: DNS (Command and Control) | T1048.003 Exfiltration Over Alternative Protocol (Exfiltration) |
| `PORT_SCAN` | T1046 Network Service Discovery (Discovery) | T1595.001 Active Scanning: Scanning IP Blocks (Reconnaissance) |
| `SYN_FLOOD` | T1498.001 Direct Network Flood (Impact) | T1046 Network Service Discovery (Discovery) |

The mapping also carries `description` and `recommended_actions`, which the
incident report includes. See [MITRE_ATTACK_MAPPING.md](MITRE_ATTACK_MAPPING.md)
for full details.

## 4. Incident investigation reports

`victim/incident_report.py` converts alert rows into incident reports:

```bash
python3 victim/incident_report.py --db ids.db --out incidents.html
python3 victim/incident_report.py --db ids.db --out incidents.md --format md
python3 victim/incident_report.py --db ids.db --out high_p2.md --format md \
  --min-severity high --src 10.0.0.5 --category DNS_TUNNEL
```

Algorithm:

1. Filter alerts by `--src` and `--category` if provided.
2. Group by `(src_ip, category)`.
3. Sort each group by timestamp; start a new incident when the gap between
   consecutive alerts exceeds `--gap` seconds (default 900 = 15 minutes).
4. Filter incidents whose maximum severity is at least `--min-severity`.
5. Sort incidents by start time and limit to `--max-incidents` (default 25).
6. Assign IDs `INC-YYYYMMDD-NNN` using the UTC start date.

Each incident contains UTC start/end, duration, alert count, max
severity/priority/risk, source/destination IP sets, ATT&CK mapping table,
threat description, alert timeline, correlated DNS or port evidence from
SQLite, recommended actions and an analyst notes template.

Details and an output example: [INCIDENT_INVESTIGATION.md](INCIDENT_INVESTIGATION.md).

## 5. Splunk integration

`victim/splunk_hec.py` posts one HTTP Event Collector envelope per alert:

```json
{
  "time": 1700000006.55,
  "host": "10.0.0.5",
  "source": "dns-tunnel-ids",
  "sourcetype": "dns_ids:alert",
  "event": {
    "ts_iso": "2023-11-14T22:13:26.550Z",
    "priority": "P2",
    "severity": "high",
    "risk": 78,
    "category": "DNS_TUNNEL",
    "src_ip": "10.0.0.5",
    "dst_ip": "10.0.0.10",
    "mitre_id": "T1071.004",
    "mitre_technique": "Application Layer Protocol: DNS",
    "mitre_tactic": "Command and Control",
    "detail": "entropy=5.08 name_len=82 label_len=56 rate=2 qtype=TXT"
  },
  "index": "ids"
}
```

Capture flags: `--splunk-hec`, `--splunk-token`, `--splunk-index`,
`--splunk-sourcetype`, `--splunk-insecure`, `--splunk-dry-run`.

Splunk-side assets live in `victim/splunk/`:

- `props.conf` - JSON extraction, timestamp parsing, field aliases.
- `inputs.conf` - Universal Forwarder example for monitoring `alerts.jsonl`.
- `savedsearches.conf` - P1/P2 triage queue, severity/priority breakdown,
  ATT&CK coverage, DNS tunnel sources, port scan sources, FP watchlist,
  incident timeline.
- `ids_dashboard.xml` - dashboard with severity filter and panels for alert
  counts, ATT&CK coverage, top sources, triage queue and recent alerts.

Offline demo: `tools/mock_splunk_hec.py` and `--splunk-dry-run`. Full details:
[SPLUNK_INTEGRATION.md](SPLUNK_INTEGRATION.md).

## 6. False-positive analysis and detection tuning

`victim/fp_analysis.py` closes the feedback loop:

1. Groups stored alerts by `(src_ip, category)` and computes count, average
   score, max score, max severity and max risk.
2. Pulls correlated DNS queries (within 60 seconds of each `DNS_TUNNEL` alert)
   and matches qnames against known benign suffixes
   (`cdn.example.net`, `akamai*`, `cloudfront.net`, `amazonaws.com`, etc.).
3. Flags candidate false positives:
   - benign suffix matched -> allowlist suggestion with `qname_suffix` and
     `max_score = min(5, max_score + 0.5)`,
   - repeated alert group (>= 2 alerts) with average score < 3.2 -> allowlist
     suggestion with `max_score = min(5, avg_score + 0.5)`,
   - otherwise verdict is `monitor` or `probable true positive`.
4. Simulates `entropy_thresh` values 4.2, 4.4, 4.6, 4.8, 5.0 against every
   stored DNS query using a simplified score (entropy + name length + qtype).
   It keeps at least 90% of TXT/ANY-flagged queries and chooses the smallest
   threshold that removes all A/other flags. Demo result: **4.8**.
5. Reports stored allowlist suppressions so tuning impact is visible.
6. Optionally writes suggestions with `--write-allowlist` (use
   `--append-allowlist` to merge).

Allowlist suppression in the rule engine is bounded by `max_score` so
high-confidence tunnel behaviour still alerts even for allowlisted hosts. Full
details and schema: [FALSE_POSITIVE_ANALYSIS.md](FALSE_POSITIVE_ANALYSIS.md).

## 7. Complete demo walkthrough

```bash
# Detect
python3 tools/gen_demo_pcap.py --out /tmp/demo.pcap
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo.db \
  --log /tmp/alerts.jsonl --splunk-dry-run /tmp/hec.jsonl

# Summarise
python3 victim/report.py --db /tmp/demo.db --out /tmp/report.html

# Investigate
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.md --format md

# Tune
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.md \
  --write-allowlist /tmp/allowlist.auto.json

# Re-run with suppression and Splunk HEC output
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo_allow.db \
  --allowlist victim/allowlist.example.json \
  --splunk-dry-run /tmp/hec_allow.jsonl
```

Outcome:

- First run: 4 alerts including the benign `10.0.0.20` CDN DNS_TUNNEL false
  positive (medium/P3).
- FP analysis: 1 candidate group, 1 allowlist suggestion, recommended entropy
  threshold 4.8.
- Second run: 3 alerts, 18 suppressed findings recorded; the benign false
  positive no longer raises an alert.
