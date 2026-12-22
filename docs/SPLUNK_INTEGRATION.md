# Splunk Integration

The IDS can send every alert to a Splunk HTTP Event Collector (HEC) endpoint
using only the Python standard library. Ready-to-use Splunk configuration files
and a local mock collector support offline demonstrations.

## 1. HEC envelope

`victim/splunk_hec.py` wraps each alert as:

```json
{
  "time": 1700000006.55,
  "host": "10.0.0.5",
  "source": "dns-tunnel-ids",
  "sourcetype": "dns_ids:alert",
  "index": "ids",
  "event": {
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
      "qname": "...",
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
}
```

- `host` is the alert `src_ip`, enabling per-host pivoting.
- `time` is the alert epoch timestamp.
- The full alert dict (including `ts_iso`, `priority`, `risk`, MITRE fields and
  structured evidence) is inside `event`.
- The URL is normalized: passing `https://splunk:8088` appends
  `/services/collector/event`; passing the full endpoint is also accepted.
- The authorization header is `Authorization: Splunk <token>`.

## 2. Capture flags

```bash
python3 victim/capture.py --pcap demo.pcap --db ids.db \
  --splunk-hec https://splunk.example:8088 \
  --splunk-token "$SPLUNK_HEC_TOKEN" \
  --splunk-index ids \
  --splunk-sourcetype dns_ids:alert
```

| Flag | Default | Description |
|---|---|---|
| `--splunk-hec` | - | HEC base URL or full `/services/collector/event` URL |
| `--splunk-token` | - | HEC token; required when `--splunk-hec` is used |
| `--splunk-index` | `ids` | target index |
| `--splunk-sourcetype` | `dns_ids:alert` | source type |
| `--splunk-insecure` | off | disable TLS certificate verification (lab only) |
| `--splunk-dry-run` | - | append HEC envelopes to a JSONL file instead of POSTing |

If a POST fails (network error, bad token), `capture.py` continues and prints
`[splunk HEC failed: <reason>]`; the local SQLite alert and other channels are
still written.

### Dry-run mode

```bash
python3 victim/capture.py --pcap demo.pcap --db ids.db \
  --splunk-dry-run /tmp/hec_events.jsonl
```

Each line is a complete HEC envelope. Useful for unit testing or for feeding a
Universal Forwarder/script.

## 3. Local mock collector

`tools/mock_splunk_hec.py` implements an HEC-compatible endpoint:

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

Mock server behavior:

- Accepts only `POST /services/collector/event` (other paths return 404 with an
  HEC-style error body).
- If `--token` is set, requires `Authorization: Splunk <token>` (otherwise 401).
- Validates JSON (400 on invalid input).
- Prints a summary line per event:
  `[HEC] #1 index=ids sourcetype=dns_ids:alert src=10.0.0.5 category=DNS_TUNNEL severity=high priority=P2 mitre=T1071.004`.
- With `--out`, appends received envelopes as JSONL; `--verbose` prints full
  pretty JSON instead of summary lines.
- On Ctrl-C prints the total received count.

## 4. Splunk setup

### 4.1 Create an index and HEC token

1. In Splunk Web: Settings -> Indexes -> New Index, name `ids`.
2. Settings -> Data inputs -> HTTP Event Collector -> Global Settings:
   - enable HEC,
   - choose HTTP port (default `8088`),
   - configure TLS as appropriate for your lab.
3. New Token:
   - name: `dns-ids-lab`,
   - source type: select `dns_ids:alert` (or custom),
   - allowed indexes: `ids`,
   - copy the token value.

Store the token securely (for example an environment variable) and pass it to
`capture.py --splunk-token`.

### 4.2 Install configuration files

Copy or merge `victim/splunk/` files into the Splunk app/configuration
directory (for example `$SPLUNK_HOME/etc/apps/dns_ids/local/`):

| File | Purpose |
|---|---|
| `props.conf` | Settings for `[dns_ids:alert]`: JSON mode, timestamp parsing from `ts_iso`, field aliases, MITRE extraction |
| `inputs.conf` | Example Universal Forwarder file monitor for `alerts.jsonl` |
| `savedsearches.conf` | Seven ready-made searches (triage queue, severity breakdown, ATT&CK coverage, DNS tunnel sources, port scan/SYN sources, FP watchlist, incident timeline) |
| `ids_dashboard.xml` | Simple XML dashboard (`form` version 1.1) with severity filter and panels |

`inputs.conf` example monitors
`/home/kshitij/dns-tunnel-ids/victim/alerts.jsonl`; edit the path for your
deployment if you choose file monitoring instead of HEC.

After deploying config changes, refresh or restart Splunk as required by your
environment. Then:

1. Dashboards -> New Dashboard -> Source -> paste/import
   `victim/splunk/ids_dashboard.xml`.
2. Or Dashboard Studio/classic import depending on your Splunk version.

### 4.3 Verify ingestion

```spl
index=ids sourcetype=dns_ids:alert | stats count by severity priority
index=ids sourcetype=dns_ids:alert | table _time ts_iso priority severity risk category src_ip dst_ip mitre_id mitre_technique detail | sort - risk
```

If `_time` is not parsed from `ts_iso`, confirm `props.conf` was applied to the
correct app and that events are using sourcetype `dns_ids:alert`.

## 5. Included saved searches

The SPL in `victim/splunk/savedsearches.conf` (all use `index=ids
sourcetype=dns_ids:alert`):

| Search name | Purpose | Core SPL |
|---|---|---|
| IDS - P1 P2 Triage Queue | Highest-priority alerts | Filter `(priority="P1" OR priority="P2")`, table key fields, `sort - risk` |
| IDS - Alert Severity and Priority Breakdown | Alert prioritisation metrics | `stats count ... by severity priority` |
| IDS - MITRE ATT&CK Coverage | Threat analysis | `stats count ... by mitre_id mitre_technique mitre_tactic` |
| IDS - DNS Tunnel Sources | Exfiltration source pivot | `category="DNS_TUNNEL"` then stats by `src_ip` |
| IDS - Port Scan and SYN Flood Sources | Recon/flood source pivot | `(category="PORT_SCAN" OR category="SYN_FLOOD")` then stats by `src_ip category` |
| IDS - False Positive Watchlist | Tuning candidates | low/medium severity repeated sources with avg score < 3.2 |
| IDS - Incident Timeline by Source | Investigation timeline | table and sort by `_time` with severity/priority/risk/MITRE fields |

Example triage search:

```spl
index=ids sourcetype=dns_ids:alert (priority="P1" OR priority="P2")
| table _time priority severity risk category src_ip dst_ip mitre_id mitre_technique score detail
| sort - risk
```

Example ATT&CK coverage:

```spl
index=ids sourcetype=dns_ids:alert
| stats count values(category) as categories values(severity) as severities
  by mitre_id mitre_technique mitre_tactic
| sort - count
```

## 6. Dashboard

`victim/splunk/ids_dashboard.xml` is a Simple XML form with:

- time range input and minimum severity filter (`*`, `critical`, `high`,
  `medium`, `low`),
- stat panels: alerts in scope, P1/P2 urgent alerts, ATT&CK techniques
  observed, source hosts,
- chart: alert prioritisation by severity and priority,
- table: ATT&CK coverage,
- tables: top alert sources, P1/P2 triage queue, recent alerts for event
  investigation.

Tokens are bound to the `index=ids sourcetype=dns_ids:alert` base search in
each panel, so the dashboard works once the data is ingested.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `capture.py` errors: `--splunk-hec requires --splunk-token` | Provide `--splunk-token` even with the mock server. |
| `[splunk HEC failed: HTTP Error 401]` | Token mismatch; check `--splunk-token` and mock `--token`. |
| `[splunk HEC failed: HTTP Error 404]` | URL path wrong; pass base host:port or full `/services/collector/event`. |
| TLS verification failure | Use the correct CA, or `--splunk-insecure` for a self-signed lab instance only. |
| Events visible but `_time` is ingestion time | Ensure `props.conf` for `dns_ids:alert` is installed and parsed (it uses `ts_iso`). |
| `event` fields not extracted | Check `KV_MODE = json` / `AUTO_KV_JSON = true` in props and that HEC sends the event object. |
| Dashboard search returns nothing | Confirm index name is `ids` (or edit the search), and token's allowed index includes it. |

## 8. Security and limitations

- Prefer passing the token via environment variable expansion rather than
  committing it or shell history.
- `--splunk-insecure` disables TLS verification; never use it outside a lab.
- Events are sent synchronously one alert at a time; failures are logged but
  not retried, and sending is single-threaded. For production volume, batch
  events or use an asynchronous queue/forwarder.
- `inputs.conf` is an alternative file-monitoring path using `alerts.jsonl`;
  pick HEC or file monitoring according to your deployment.
- Index, sourcetype and token names are examples; adjust to your Splunk
  governance standards.
