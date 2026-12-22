# Technical Deep Dive — DNS Tunnel \& Port Scan IDS

## 1\. Project in one sentence

A two-VM (attacker/victim) lab built in **pure Python 3 stdlib (zero dependencies)** that implements a working DNS tunneling exfiltration tool, a raw TCP port scanner, and a victim-side Intrusion Detection System that detects both attacks, classifies alerts by risk/severity/priority, maps them to MITRE ATT&CK, and surfaces them via console, JSON logs, webhook, Splunk HEC, SQLite, HTML reports, incident investigation reports, false-positive tuning analysis, and Grafana.

## 2\. Why this matters

* DNS tunneling is a real APT technique: almost every network allows UDP/53 outbound, so attackers encode stolen data into DNS queries to exfiltrate past firewalls.
* Port scanning is the standard reconnaissance phase of every attack kill chain.
* An IDS must detect these with **minimal false positives** — hence entropy + behavioral scoring instead of simple signature matching.

## 3\. Architecture

```
ATTACKER VM                         VICTIM VM
scanner.py ── TCP scan ────────►    capture.py ──► parser.py
dns\\\\\\\_tunnel.py ── DNS tunnel ──►         │
                                        ├─ detectors/dns\\\\\\\_ids.py (entropy/rate + evidence)
                                        ├─ detectors/portscan\\\\\\\_ids.py (SYN rate/ports/handshakes)
                                        ├─ dns\\\\\\\_server.py (tunnel receiver on :53)
                                        │       │
                                        ▼       ▼
                                  rule\\\\\\\_engine.py (thresholds + cooldown + risk/severity/priority
                                        │             + ATT&CK mapping + allowlist suppression)
                                        │
                                 alert.py → console / alerts.jsonl / webhook / Splunk HEC
                                 db.py → SQLite (alerts, suppressions, dns\\\\\\\_queries,
                                                 port\\\\\\\_activity, packets)
                                        │
                        report.py / incident_report.py / fp_analysis.py / Grafana
```

Key flow: `capture.py` sniffs live via raw sockets (AF\_PACKET, root) or replays a pcap → `parser.py` decodes Ethernet/IP/TCP/UDP/DNS (hand-written `struct` parsers, incl. DNS label compression) → detectors emit scored "findings" → `rule\\\\\\\_engine.py` converts findings to alerts → persisted/emitted.

## 4\. The attack tools (red side)

### `attacker/scanner.py` — TCP port scanner

* **Connect scan** (userland `socket.connect`): open / closed / filtered via exceptions.
* **SYN scan** (raw sockets, root): crafts SYN with correct IP/TCP checksums, reads raw SYN-ACK/RST to classify open/closed/filtered — never completes the handshake (stealth, evades most app-layer logs).
* Range parsing: `22,80,443`, `1-1024`, mixed.

### `attacker/dns\\\\\\\_tunnel.py` — DNS tunnel client

* Splits data into ≤32-byte chunks (DNS label limit: 63 chars per label, base32 encoding), sends each chunk as a **TXT-query** label like `0001.<b32chunk>.<session>.tun.<domain>`.
* Protocol: `start.<sid>.<n>.tun` → N data chunks → `end.<sid>.tun`; the server ACKs each chunk in TXT answers, so the client verifies completeness.
* Exfiltrates files or inline messages over UDP/53.

### `victim/dns\\\\\\\_server.py` — tunnel receiver (why we can "see" the attack)

* UDP :53 responder; reassembles out-of-order chunks (`TunnelSession`, seq-indexed dict), writes recovered file. This makes the lab end-to-end verifiable: attacker exfiltrates → IDS alerts → server has the actual file.

## 5\. The detection engines (blue side)

### `detectors/dns\\\\\\\_ids.py` — DNS tunneling detection

Per-source sliding-window state (10s) combining **5 features**:

1. **Shannon entropy** of the query name — tunneled base32 data is high-entropy (random-looking), normal domains are not. Core signal.
2. **Total name length** > 40 — real queries are short.
3. **Longest label** > 30 — labels are capped at 63, tunnels push toward it.
4. **Query rate** per source within window — tunnels blast queries quickly.
5. **TXT/ANY qtype usage** — rare in normal traffic, common in tunnels.
Plus: unique-name count within window (tunnels generate many unique names).

### `detectors/portscan\\\\\\\_ids.py` — port scan / SYN flood detection

Three distinct detections in one state machine:

* **SYN\_FLOOD**: raw SYN count per source in window (≥20).
* **PORT\_SCAN (half-open/stealth)**: unique destination ports probed via SYNs (≥20) — detects SYN scans that never complete.
* **PORT\_SCAN (full connect)**: tracks completed handshakes (SYN → SYN-ACK → ACK correlation per port, ≥8) — catches connect scans too.

### `rule\\\\\\\_engine.py`

* Configurable threshold rules (`DEFAULT\\\\\\\_RULES`), **per-(source, category) 30s cooldown** to suppress alert storms while still alerting repeatedly.
* Converts 1–5 scores to a 0–100 risk (score + category impact), then severity low/medium/high/critical and priority P4–P1; enriches alerts with timestamp, source/destination IP, structured evidence and MITRE ATT&CK fields; applies allowlist suppression and tracks suppressed findings.

## 6\. SOC workflow, ATT&CK mapping and SIEM integration

Built to mirror how a SOC turns raw detections into prioritised, investigated incidents:

* **Alert severity classification & prioritisation** — `rule_engine.py` converts each 1–5 detector score into a 0–100 risk (`score/5*70 + category_impact*30`) and maps it to severity + priority: critical/P1 (risk >=85), high/P2 (>=70), medium/P3 (>=45), low/P4. DNS\\\\\\\_TUNNEL has the highest impact weight (1.0), SYN\\\\\\\_FLOOD 0.85, PORT\\\\\\\_SCAN 0.7. Triage becomes deterministic and testable.
* **Timestamp and source IP in every alert** — alerts carry local time, ISO-8601 UTC (`ts_iso`), `src_ip` and `dst_ip`. Fields persist in SQLite, JSONL, webhook, Splunk HEC (source IP becomes the Splunk `host`) and reports, enabling timeline reconstruction and per-host pivoting.
* **MITRE ATT&CK mapping** — `mitre.py` maps DNS\\\\\\\_TUNNEL → T1071.004 (Application Layer Protocol: DNS, Command and Control) + T1048.003 (Exfiltration Over Alternative Protocol); PORT\\\\\\\_SCAN → T1046 (Network Service Discovery, Discovery) + T1595.001; SYN\\\\\\\_FLOOD → T1498.001 (Direct Network Flood, Impact) + T1046. Each mapping also carries recommended responder actions, surfaced in incident reports.
* **Incident investigation reports** — `incident_report.py` groups alerts by (source IP, category) with an inactivity gap (default 900s) and produces a SOC-style report (HTML or Markdown): incident ID, UTC start/end, duration, max risk/severity/priority, ATT&CK technique/tactic, alert timeline, correlated DNS/port evidence pulled from SQLite, recommended actions and an analyst notes block.
* **Splunk integration** — `splunk_hec.py` sends one HTTP Event Collector envelope per alert (`time`, `host`, `source`, `sourcetype=dns_ids:alert`, `index`, full `event`). `capture.py` exposes `--splunk-hec/--splunk-token/--splunk-index/--splunk-insecure`, plus `--splunk-dry-run` and `tools/mock_splunk_hec.py` for offline demos. `victim/splunk/` ships props.conf, inputs.conf, savedsearches.conf (P1/P2 triage, severity breakdown, ATT&CK coverage, FP watchlist) and a Simple XML dashboard.
* **False-positive analysis & detection tuning** — `fp_analysis.py` reviews stored alerts/queries, flags benign-suffix false positives and repeated low-confidence sources, simulates entropy thresholds (4.2→5.0) against stored DNS queries, and recommends an `entropy_thresh` that removes A-record noise while keeping >=90% of TXT/ANY detections (demo: 4.8). `--write-allowlist` writes suggested entries. The rule engine supports allowlists matching `src_ip`, `category`, `qname_suffix`/`qname` and `max_score`, records suppressed findings in the `suppressions` table and reports suppression counts. The demo pcap includes 18 benign high-entropy CDN queries to prove the workflow end to end.

## 7\. Engineering details

* **Zero dependencies**: all packet crafting/parsing is hand-rolled with `struct` — IP checksums, TCP pseudo-header checksums, DNS name compression/decompression, pcap file format (read + write), VLAN tag handling.
* **Dual mode**: live sniffing (root) or offline pcap replay — makes it testable on one machine, no VMs needed (`tools/gen\\\\\\\_demo\\\\\\\_pcap.py` generates a scripted pcap: benign DNS + FP noise + tunnel + scan).
* **Persistence \& reporting**: SQLite schema (5 tables incl. suppressions) with automatic ALTER TABLE migration, static HTML report with severity/priority cards and ATT&CK coverage, SOC incident reports (HTML/Markdown), FP analysis, Grafana dashboard JSON for the SQLite datasource.
* **Alerting channels**: colorized console (severity/priority/risk/MITRE/src IP), JSONL log, HTTP webhook, Splunk HEC (with dry-run + mock collector).
* **Structured evidence**: detectors attach evidence dicts (qname, entropy, qtypes, unique ports) to findings so alerts are investigable, not just a score.
* **Error tolerance**: pcap `ValueError` guards, malformed DNS → `dns\\\\\\\_malformed` kind, name decompression jump-limit (32) against decompression bombs, label length validation; HEC send failures never crash the capture loop.

## 8\. Limitations and trade-offs

* Detectors are **threshold/statistical, not ML** — tunable but can false-positive on high-entropy legit names (e.g., CDNs, random subdomains) and false-negative on slow/thin tunnels (tunneling at low rates or with small chunks defeats entropy). `fp_analysis.py` + allowlists mitigate this operationally but do not eliminate it.
* Live mode sniffs only IPv4, Ethernet frames; no IPv6, no TCP reassembly/stream content inspection.
* No encryption/authentication on the tunnel (raw base32) — it's a lab PoC, not production tooling.
* Single-threaded per-source state; no concurrency/scale story.
* Scoring thresholds are hard-coded in detector constructors — tuning requires code edits or CLI `--window`; Splunk configs are provided as files, not auto-installed.

## 9\. Technical Q&A

* **How does entropy detection work?** Shannon entropy over the qname characters; random/encoded data → \~4–5 bits/char, readable domains → \~2–3; threshold at 4.2 (FP analysis recommends 4.8 for the demo mix).
* **Why would an attacker use DNS tunneling?** Firewalls let UDP/53 out; no egress filtering; blends into DNS traffic; hard to block without breaking DNS.
* **How would you improve detection?** Baseline per-domain entropy (mahimahi-like distributions), machine learning (isolation forest / per-source behavioral profiles), correlated response volume (query size vs response size), TLS-over-DNS (DoH) analysis, and per-domain reputation.
* **What's the alert pipeline?** detector finding with evidence → rule (min\_score + cooldown) → allowlist check (suppress) → risk/severity/priority + ATT&CK mapping → SQLite/JSONL/webhook/Splunk → HTML/incident/FP reports.
* **How do you prioritise alerts?** risk = score/5*70 + category impact*30 → severity (critical/high/medium/low) → priority (P1–P4); P1/P2 triage queue in Splunk and incident report filters.
* **How did you tune false positives?** `fp_analysis.py` finds benign-suffix and repeated low-confidence alerts, simulates entropy thresholds against stored queries (recommending 4.8), and writes a `max_score`-bounded allowlist; suppressed findings remain visible in the DB/report.
* **How does Splunk integration work?** HEC client posts one JSON envelope per alert with sourcetype `dns_ids:alert`; `props.conf` parses JSON/time; `savedsearches.conf` and `ids_dashboard.xml` provide triage, ATT&CK coverage and FP watchlist views. Mock HEC server + dry-run make it demoable offline.
* **Difference between SYN and connect scan detection?** SYN scan never completes handshake → only SYNs with no ACK follow-up; connect scan shows the full SYN/SYN-ACK/ACK triple — two separate PORT\_SCAN rules handle both.
* **How did you validate?** Two-VM live demo + scripted pcap replay; expected alerts: `DNS\\\\\\\_TUNNEL`, `SYN\\\\\\\_FLOOD`, `PORT\\\\\\\_SCAN`, plus a deliberate CDN false positive that the allowlist suppresses; incident and FP reports generated from the same DB.

## 10\. Project pitch

> "I built a zero-dependency, two-VM IDS lab in Python that detects two real-world attack classes. On the attacker side, a raw-socket SYN scanner and a DNS tunneling client that exfiltrates files as TXT DNS queries. On the victim side, a live packet-capture IDS with hand-written protocol parsers, a DNS-tunnel detector combining Shannon entropy, name length, query rate and qtype heuristics, and a port-scan detector that separately flags half-open scans, full connect scans and SYN floods. Findings carry structured evidence and flow through a rule engine with cooldowns, risk-based severity/priority classification, MITRE ATT&CK mapping and allowlist suppression into SQLite, then out to console alerts, JSON logs, webhooks, Splunk HEC, a static HTML report, SOC incident investigation reports, false-positive tuning analysis and a Grafana dashboard. Everything is stdlib-only and testable offline via generated pcaps."

