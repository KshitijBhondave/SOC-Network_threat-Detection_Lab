# Contributing to DNS Tunnel & Port Scan IDS

Thanks for your interest in improving this project. It is a defensive security
lab and portfolio project, so contributions should keep it safe, reproducible
and dependency-free.

## Ground rules

- **Stdlib only.** The project intentionally has zero third-party runtime
  dependencies. Do not add `pip` packages for core features.
- **Lab-safe by design.** Attack tooling must only target hosts you own or have
  explicit written permission to test. Do not add features whose primary use is
  real-world credential theft, evasion at scale or unauthorised access.
- **Python 3.8+ compatibility.** Avoid syntax that requires a newer interpreter
  unless the minimum version is raised everywhere in the docs.
- **Keep the demo reproducible.** `tools/gen_demo_pcap.py` should stay
  deterministic (fixed timestamps and seeded randomness) so documents and tests
  produce the same expected alerts.

## Development setup

No installation is required.

```bash
git clone <your-fork-url>
cd dns-tunnel-ids
python3 --version
python3 tools/gen_demo_pcap.py --out /tmp/demo.pcap
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo.db
```

## Project layout

| Path | Purpose |
|---|---|
| `attacker/` | Offensive lab tools (port scanner, DNS tunnel client, packet crafting) |
| `victim/` | Defensive IDS (capture, parsers, detectors, rule engine, DB, alerts) |
| `victim/detectors/` | Detection logic and scoring |
| `victim/splunk/` | Splunk configuration files |
| `tools/` | Demo pcap generator, mock Splunk HEC, PDF generator |
| `docs/` | Project documentation |
| `tests/` | Reserved for automated tests (see roadmap) |

## Making changes

1. Open an issue describing the bug or feature and the expected behaviour.
2. Create a topic branch: `git checkout -b feature/short-description`.
3. Keep commits focused and write imperative commit messages
   (for example `Add IPv6 parsing to parser.py`).
4. Update documentation when flags, schema or output change.
5. Run the checks below before opening a pull request.

```bash
# Syntax check every Python file
python3 -m compileall -q attacker victim tools

# End-to-end smoke test
python3 tools/gen_demo_pcap.py --out /tmp/demo.pcap
python3 victim/capture.py --pcap /tmp/demo.pcap --db /tmp/demo.db \
  --log /tmp/alerts.jsonl --splunk-dry-run /tmp/hec.jsonl
python3 victim/report.py --db /tmp/demo.db --out /tmp/report.html
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.html
python3 victim/incident_report.py --db /tmp/demo.db --out /tmp/incidents.md --format md
python3 victim/fp_analysis.py --db /tmp/demo.db --out /tmp/fp_analysis.md
```

Expected on the current demo pcap: 4 alerts (DNS_TUNNEL, SYN_FLOOD,
PORT_SCAN plus the deliberate benign CDN DNS_TUNNEL false positive), and
3 alerts plus 18 suppressions when `victim/allowlist.example.json` is used.

## Adding a new detection

1. Add or extend a detector under `victim/detectors/`.
2. Return findings with `category`, `score`, `ts`, `src`, `dst`, `detail` and a
   structured `evidence` dict.
3. Register thresholds in `DEFAULT_RULES` and impact in `CATEGORY_IMPACT` in
   `victim/rule_engine.py`.
4. Add a MITRE ATT&CK mapping and recommended actions in `victim/mitre.py`.
5. If the category needs new data, update `victim/db.py` (including a migration)
   and `victim/report.py`.
6. Add tests or demo pcap coverage and update the detection docs.

## Adding documentation

Docs live in `docs/` and are linked from `README.md`. Use ASCII where possible
and GitHub-flavored Markdown (tables, fenced code blocks, Mermaid diagrams).
Keep commands copy-pasteable from the repository root unless stated otherwise.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open public issues for vulnerabilities in
the project itself or for leaked secrets/tokens.

## Code of conduct

Be respectful and constructive. Harassment, discrimination or encouragement of
unauthorised use of the tools is not acceptable.
