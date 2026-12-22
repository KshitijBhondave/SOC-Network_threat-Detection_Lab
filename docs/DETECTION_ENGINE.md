# Detection Engine

The IDS uses two stateful, threshold-based detectors followed by a rule engine.
All logic is deterministic and inspectable; there is no machine learning.

## 1. DNS tunnel detector (`victim/detectors/dns_ids.py`)

For each source IP, the detector keeps a sliding window (default 10 seconds) of
query timestamps and unique qnames. For every DNS query it computes:

| Feature | Default threshold | Score contribution |
|---|---|---|
| Shannon entropy of qname | `>= 4.2` | `1.0 + min((entropy - 4.2) / 2, 2.0)` |
| Total qname length | `>= 40` | `+0.75` |
| Longest label length | `>= 30` | `+0.75` |
| Query rate per source in window | `>= 15` | `+1.0` |
| QTYPE is `TXT` or `ANY` | - | `+0.5` |
| Unique qnames in window | `>= 25` and score `>= 1.5` | `+1.0` |

A finding is produced when `score >= 1.5`; the rule engine raises an alert at
`min_score >= 2.0` with a 30-second cooldown per `(source, category)`.

### Shannon entropy

```text
H = -sum(p_i * log2(p_i)) for each character c in qname
```

Encoded tunnel labels (base32/base64-like) are close to random, so qnames reach
roughly 4.5-5.1 bits/character. Readable domains are typically 3 bits/character
or lower. Entropy alone is not sufficient: long random-looking CDN or telemetry
subdomains can also score high, which is why the detector combines length,
rate, qtype and unique-name features and why false-positive tuning exists.

### Structured evidence

Every `DNS_TUNNEL` finding attaches:

```json
{
  "qname": "0000.R6KCSN...GCSA====.ab12cd.tun.lab.local",
  "qtype": "TXT",
  "entropy": 5.077,
  "name_len": 82,
  "label_len": 56,
  "rate": 2,
  "unique_names": 2
}
```

This supports investigation (`qname`/`qtype`) and allowlist matching
(`qname_suffix`).

### Tuning knobs

Constructor arguments of `DNSIds`:

```python
DNSIds(window=10.0, entropy_thresh=4.2, length_thresh=40,
       label_thresh=30, rate_thresh=15)
```

`--window` is exposed by `capture.py`; the other thresholds are changed in
`capture.py` (or via the constructor when embedding the detector). The FP
analysis tool simulates `entropy_thresh` values from 4.2 to 5.0 against stored
DNS queries.

## 2. Port scan detector (`victim/detectors/portscan_ids.py`)

One state machine per source IP tracks SYN timestamps, unique SYN destination
ports, observed SYN-ACK ports and completed handshake ports within a sliding
window (default 10s).

| Category | Trigger | Score |
|---|---|---|
| `SYN_FLOOD` | `SYN count >= 20` (`syn_thresh`) | `1.0 + min(2.0, (syns - 20) / 20)` |
| `PORT_SCAN` (half-open) | `unique SYN ports >= 20` (`ports_thresh`) | `1.0 + min(2.0, (ports - 20) / 20)` |
| `PORT_SCAN` (connect) | `completed handshakes >= 8` (`hshake_thresh`) | `1.0 + min(2.0, (h - 8) / 8)` |

Notes:

- A completed handshake is correlated as SYN on port P, SYN-ACK from the
  victim with source port P, then ACK from the scanner to P. This distinguishes
  full connect scans from stealth SYN scans that never complete the handshake.
- The connect-scan finding is attributed to the scanner as `src` and the
  scanned host as `dst`.
- Evidence includes `ports_sample` (up to 32 ports), counts and window.

Tuning knobs: `PortScanIds(window=10.0, syn_thresh=20, ports_thresh=20,
hshake_thresh=8)`.

## 3. Rule engine (`victim/rule_engine.py`)

### Default rules

```python
DEFAULT_RULES = {
    "DNS_TUNNEL": {"min_score": 2.0},
    "PORT_SCAN":  {"min_score": 2.0},
    "SYN_FLOOD":  {"min_score": 2.0},
}
```

### Cooldown

Alerts use a per-`(source IP, category)` 30-second cooldown. Detector findings
inside the cooldown are discarded before alerting. Suppressed findings do not
update the cooldown state.

### Risk, severity and priority

```python
CATEGORY_IMPACT = {
    "DNS_TUNNEL": 1.00,
    "SYN_FLOOD": 0.85,
    "PORT_SCAN": 0.70,
}

risk = round(min(score, 5.0) / 5.0 * 70.0 + category_impact * 30.0)   # 0-100
```

| Severity | Risk range | Priority |
|---|---|---|
| `critical` | 85-100 | `P1` |
| `high` | 70-84 | `P2` |
| `medium` | 45-69 | `P3` |
| `low` | 0-44 | `P4` |

Example outcomes:

| Category | Raw score | Risk | Severity / priority |
|---|---|---|---|
| `DNS_TUNNEL` | 2.0 | 58 | medium / P3 |
| `DNS_TUNNEL` | 3.44 | 78 | high / P2 |
| `DNS_TUNNEL` | 4.5+ | 88+ | critical / P1 |
| `PORT_SCAN` | 2.0 | 49 | medium / P3 |
| `PORT_SCAN` | 4.0 | 77 | high / P2 |
| `SYN_FLOOD` | 2.0 | 54 | medium / P3 |

Category impact means an exfiltration-capable DNS tunnel outranks a simple
scan at the same raw score.

### Allowlist matching

`RuleEngine.load_allowlist(path)` accepts either a JSON list or:

```json
{
  "version": 1,
  "entries": [
    {
      "src_ip": "10.0.0.20",
      "category": "DNS_TUNNEL",
      "qname_suffix": "cdn.example.net",
      "max_score": 4.0,
      "reason": "Known telemetry/CDN endpoint in demo pcap"
    }
  ]
}
```

An entry matches a finding when all specified fields match:

| Field | Match semantics |
|---|---|
| `src_ip` | exact source IP match |
| `category` | exact category match |
| `qname_suffix` | `evidence.qname` ends with this suffix (case-insensitive) |
| `qname` | exact `evidence.qname` match (case-insensitive) |
| `max_score` | finding `score <= max_score` (bounded suppression) |

Because `max_score` bounds the suppression, a benign host that suddenly emits a
high-confidence tunnel can still alert. Suppressed findings are returned by
`evaluate()` and stored in the `suppressions` table with the matched reason.

## 4. MITRE ATT&CK enrichment

Each alert receives `mitre_id`, `mitre_technique`, `mitre_tactic` and
`mitre_secondary`. See [MITRE_ATTACK_MAPPING.md](MITRE_ATTACK_MAPPING.md).

## 5. Threshold summary

| Layer | Setting | Default | Location |
|---|---|---|---|
| DNS detector | window | 10s | `capture.py --window` |
| DNS detector | entropy threshold | 4.2 | `DNSIds(...)` |
| DNS detector | qname length | 40 | `DNSIds(...)` |
| DNS detector | longest label | 30 | `DNSIds(...)` |
| DNS detector | query rate | 15/window | `DNSIds(...)` |
| Port scan detector | SYN count | 20 | `PortScanIds(...)` |
| Port scan detector | unique ports | 20 | `PortScanIds(...)` |
| Port scan detector | completed handshakes | 8 | `PortScanIds(...)` |
| Rule engine | `min_score` | 2.0 | `DEFAULT_RULES` |
| Rule engine | cooldown | 30s | `RuleEngine(cooldown=...)` |
| Rule engine | category impact | 1.0 / 0.85 / 0.7 | `CATEGORY_IMPACT` |

## 6. Detection limitations

- Thresholds are static; legitimate high-entropy, long, high-rate queries can
  trigger `DNS_TUNNEL`. Use `fp_analysis.py` to measure and tune.
- Low-and-slow or small-chunk tunnels may stay under rate/length thresholds.
- Entropy is computed over the full qname, so a long random label with a long
  fixed domain can dilute the entropy score.
- TCP detection covers SYN/SYN-ACK/ACK/RST/FIN only; there is no stream
  reassembly or application-layer inspection.
- IPv6 and tunneled/encrypted DNS (DoH/DoT) are not parsed.
