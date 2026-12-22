# Roadmap

This roadmap lists realistic improvements for the lab. Items are intentionally
scoped so the project stays dependency-free and easy to demo.

## Completed

- [x] Pure-stdlib packet crafting and parsing (Ethernet/802.1Q, IPv4, TCP, UDP,
      DNS name compression)
- [x] Live capture (`AF_PACKET`) and offline pcap replay
- [x] DNS tunnel detector (entropy, qname/label length, rate, qtype, unique
      names) with structured evidence
- [x] Port scan detector (SYN flood, unique-port half-open scan, completed
      handshake connect scan)
- [x] Rule engine with thresholds, cooldown, risk/severity/priority
- [x] MITRE ATT&CK mapping with recommended responder actions
- [x] Allowlist suppression with bounded `max_score` and suppression audit rows
- [x] SQLite persistence and automatic schema migration
- [x] Console, JSONL, webhook and Splunk HEC alert channels
- [x] Mock Splunk HEC collector, Splunk configs and Simple XML dashboard
- [x] HTML report, SOC incident reports (HTML/Markdown), FP analysis
      (Markdown/JSON) and Grafana dashboard
- [x] Deterministic demo pcap with deliberate false-positive traffic
- [x] Portfolio documentation set and generated PDF deep dive

## Next (v1.2)

- [ ] **Automated test suite**: `unittest` (stdlib) tests for pktlib parsing,
  detectors, rule engine/severity, allowlist matching, incident grouping and FP
  analysis; include the smoke test in CI.
- [ ] **CI workflow**: GitHub Actions running `compileall`, unit tests and the
  demo pcap end-to-end check on push and pull request.
- [ ] **Detector CLI tuning flags**: expose `--entropy-thresh`, `--length-thresh`,
  `--label-thresh`, `--rate-thresh`, `--syn-thresh`, `--ports-thresh`,
  `--hshake-thresh` and `--cooldown` on `capture.py`.
- [ ] **Allowlist management**: expiry timestamps, validation on load, a summary
  command and suppression retention limits.
- [ ] **Sample reports**: commit small example outputs under `examples/` so
  portfolio visitors can inspect HTML/Markdown reports without running code.
- [ ] **Packet-level evidence**: store alert evidence JSON in report/incident
  tables and expose per-incident packet counts from the `packets` table.

## Later

- [ ] **Protocol coverage**: IPv6, multiple VLAN tags, IPv6 extension headers,
  pcapng input.
- [ ] **TCP stream awareness**: lightweight flow tracking and reassembly for
  payload/exfil volume estimates (still stdlib only where practical).
- [ ] **Detection quality**: per-domain entropy baselines, qname length/entropy
  histograms per resolver, response-size vs query-size correlation, NXDOMAIN
  rate, and slow-tunnel detection over longer windows.
- [ ] **More detections**: DNS amplification indicators, DGA-like name scoring,
  repeated failed connections, service sweep detection, SYN-ACK reflection
  patterns.
- [ ] **Sigma rule export**: generate Sigma rules matching the detector logic
  for use in other SIEMs.
- [ ] **Splunk app packaging**: package `victim/splunk/` as a proper Splunk app
  with `app.conf`, nav/default.xml and lookup definitions.
- [ ] **Asynchronous delivery**: queue/batch webhook and HEC events with retry
  and backoff while keeping SQLite writes durable.
- [ ] **Performance**: bounded state maps (LRU/expiry) per source, optional
  batch DB commits, profiling against larger pcaps.
- [ ] **Packaging and docs**: Docker compose lab (attacker/victim/Splunk mock),
  man-page style CLI reference, screenshots of reports and dashboards.

## Research ideas

- Compare threshold-based tuning against unsupervised anomaly detection
  (isolation forest or simple clustering) on the stored feature set while
  keeping explainability.
- Evaluate detection of DNS-over-HTTPS/TLS metadata and encrypted DNS patterns
  at the network layer.
- Model attacker trade-offs: chunk size vs query rate vs entropy dilution and
  derive optimal detector thresholds for a given false-positive budget.
