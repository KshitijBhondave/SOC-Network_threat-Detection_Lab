# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-21

### Added

- **Alert severity classification and prioritisation**: 0-100 risk score
  (`score/5*70 + category_impact*30`), severity mapping
  (`low`/`medium`/`high`/`critical`) and priority mapping (`P4`-`P1`).
- **Enriched alert fields**: ISO-8601 UTC timestamp (`ts_iso`), `priority`,
  `risk`, MITRE ATT&CK fields and structured `evidence` in console, JSONL,
  webhook, Splunk HEC and SQLite alerts.
- **MITRE ATT&CK mapping** (`victim/mitre.py`): DNS_TUNNEL -> T1071.004 +
  T1048.003, PORT_SCAN -> T1046 + T1595.001, SYN_FLOOD -> T1498.001 + T1046,
  with recommended responder actions.
- **SOC-style incident investigation reports** (`victim/incident_report.py`):
  HTML and Markdown output, incident grouping by source/category with an
  inactivity gap, alert timeline, correlated DNS/port evidence, ATT&CK mapping,
  recommended actions and analyst notes.
- **Splunk integration**: HEC client (`victim/splunk_hec.py`), `capture.py`
  flags (`--splunk-hec`, `--splunk-token`, `--splunk-index`,
  `--splunk-sourcetype`, `--splunk-insecure`, `--splunk-dry-run`), mock HEC
  server (`tools/mock_splunk_hec.py`) and `victim/splunk/` configs
  (`props.conf`, `inputs.conf`, `savedsearches.conf`, `ids_dashboard.xml`).
- **False-positive analysis and detection tuning** (`victim/fp_analysis.py`):
  benign-suffix and low-confidence candidate detection, entropy threshold
  simulation, Markdown/JSON reports, suggested allowlist entries and
  `--write-allowlist` merge support.
- **Allowlist suppression** in `victim/rule_engine.py`: matches `src_ip`,
  `category`, `qname_suffix`/`qname` and `max_score`; suppressed findings are
  stored in the new `suppressions` table and shown in reports.
- **Structured detector evidence** in `dns_ids.py` and `portscan_ids.py`
  (qname, qtype, entropy, name lengths, rate, unique ports, handshakes).
- **Demo false-positive traffic** in `tools/gen_demo_pcap.py` (`--fp-queries`,
  18 benign high-entropy CDN queries from 10.0.0.20).
- **Portfolio documentation set**: `README.md` rewrite, `LICENSE`,
  `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.gitignore` and `docs/`
  (architecture, detection engine, MITRE mapping, usage, SOC workflow,
  Splunk integration, incident investigation, false-positive analysis,
  testing/demo, technical deep dive, roadmap).
- **Database migration**: `victim/db.py` automatically adds the new alert
  columns to existing SQLite databases.

### Changed

- `rule_engine.py` `evaluate()` now returns `(alerts, suppressed)`.
- `severity_for()` now takes the 0-100 risk score instead of the raw 1-5 score.
- HTML report (`victim/report.py`) includes priority/risk/MITRE columns,
  ATT&CK coverage, top alert sources and allowlist suppressions.
- Grafana dashboard (`victim/grafana_dashboard.json`) includes P1/P2 count,
  suppression count, MITRE coverage, enriched alert table and suppressions.
- Moved `run_commands.md` to `docs/USAGE.md` and `interview_report.*` to
  `docs/TECHNICAL_DEEP_DIVE.*`.

## [1.0.0] - 2026-08-04

### Added

- Pure-Python stdlib attacker tools: connect/SYN TCP port scanner
  (`attacker/scanner.py`) and DNS tunnel client (`attacker/dns_tunnel.py`).
- Victim-side packet capture and parsing: live AF_PACKET sniffing, pcap
  replay, Ethernet/IPv4/TCP/UDP/DNS parsing with hand-written `struct` parsers.
- Detection engines: DNS tunnel detector (Shannon entropy, name/label length,
  per-source rate, TXT/ANY usage) and port scan detector (SYN flood, unique
  ports, completed handshakes).
- Rule engine with thresholds, per-(source, category) cooldown and severity.
- Alert output to colorized console, JSONL log and optional webhook.
- SQLite persistence (`alerts`, `dns_queries`, `port_activity`, `packets`).
- DNS tunnel responder (`victim/dns_server.py`) for end-to-end exfiltration
  validation.
- HTML report (`victim/report.py`) and Grafana dashboard JSON.
- Demo pcap generator (`tools/gen_demo_pcap.py`) and PDF generator
  (`tools/make_pdf.py`).
