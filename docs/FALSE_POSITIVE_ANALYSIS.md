# False-Positive Analysis and Detection Tuning

Statistical detectors can flag legitimate high-entropy traffic such as CDN and
telemetry subdomains. This project treats false-positive handling as an
operational workflow: measure candidates, simulate tuning, apply bounded
suppression and keep an audit trail.

## 1. Usage

```bash
# Markdown report
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.md

# JSON report (machine-readable)
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.json --format json

# Write suggested entries to an allowlist file (replace/create)
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.md \
  --write-allowlist allowlist.json

# Merge suggestions into an existing allowlist
python3 victim/fp_analysis.py --db ids.db --out fp_analysis.md \
  --write-allowlist allowlist.json --append-allowlist

# Use the allowlist during capture
python3 victim/capture.py --pcap demo.pcap --db ids.db --allowlist allowlist.json
```

| Flag | Default | Description |
|---|---|---|
| `--db` | `ids.db` | SQLite database with alerts, DNS queries and suppressions |
| `--out` | `fp_analysis.md` | report output path |
| `--format` | `md` | `md` or `json` |
| `--write-allowlist` | - | write suggested entries to this JSON file |
| `--append-allowlist` | off | merge with existing entries in `--write-allowlist` |

## 2. Inputs

The analyzer reads:

- all rows from `alerts` (to build source/category groups and candidates),
- all rows from `dns_queries` (to simulate entropy thresholds),
- correlated DNS queries around each `DNS_TUNNEL` alert: `dns_near(src, ts,
  radius=60, limit=10)` ordered by entropy descending,
- all rows from `suppressions` (to show allowlist impact).

## 3. FP candidate heuristics

### Group statistics

Alerts are grouped by `(src_ip, category)`. For each group the report lists:

`src_ip`, `category`, `alerts`, `avg_score`, `max_score`, `max_severity`,
`max_risk`, `verdict`.

### Benign-suffix detection

For `DNS_TUNNEL` alerts, related queries are checked against a list of known
benign suffixes:

```text
cdn.example.net, akamaiedge.net, akamai.net, cloudfront.net,
amazonaws.com, googleusercontent.com, fastly.net, edgekey.net, azureedge.net
```

If any related qname ends with one of these suffixes, the group is marked
`likely false positive (benign domain suffix)` and a targeted suggestion is
created:

```json
{
  "src_ip": "10.0.0.20",
  "category": "DNS_TUNNEL",
  "qname_suffix": "cdn.example.net",
  "max_score": 3.07,
  "reason": "Benign domain suffix cdn.example.net triggered DNS_TUNNEL from 10.0.0.20; suppress lower-confidence matches"
}
```

`max_score` is the observed maximum score of the group plus 0.5, capped at 5.0.

### Repeated low-confidence alerts

If a group has at least 2 alerts, average score below 3.2 and no benign suffix
match, it is marked `likely false positive (repeated low confidence)` and gets
a source/category suggestion:

```json
{
  "src_ip": "10.0.0.20",
  "category": "DNS_TUNNEL",
  "max_score": 3.5,
  "reason": "Repeated low-confidence alerts from 10.0.0.20 (avg score 3.00); tune max_score"
}
```

### Verdicts

| Verdict | Condition |
|---|---|
| `likely false positive (benign domain suffix)` | related qname matches benign suffix |
| `likely false positive (repeated low confidence)` | `alerts >= 2` and `avg_score < 3.2` |
| `probable true positive` | no benign suffix and `avg_score >= 3.2` |
| `monitor` | single lower-confidence alert with no benign suffix |

These are heuristics, not ground truth; an analyst should validate before
allowlisting.

## 4. Entropy threshold simulation

The tool evaluates candidate `entropy_thresh` values `[4.2, 4.4, 4.6, 4.8, 5.0]`
against every stored DNS query using a simplified version of the detector
score:

```text
score = 0
if entropy >= threshold:      score += 1 + min((entropy - threshold) / 2, 2)
if name_len >= 40:            score += 0.75
if qtype in ("TXT", "ANY"):   score += 0.5
flagged = score >= 1.5
```

The simulation intentionally omits longest-label, rate and unique-name terms
(not available in the query table), so treat it as a directional estimate.

Selection rule:

1. Compute `base_txt` = number of TXT/ANY queries flagged at the current
   threshold 4.2.
2. A threshold is **eligible** if it still flags at least `ceil(0.9 *
   base_txt)` TXT/ANY queries (all thresholds are eligible if `base_txt == 0`).
3. Among eligible thresholds, prefer those with `A/other flagged == 0` (no
   non-TXT noise) and pick the **smallest** such threshold.
4. If none has zero noise, pick the largest eligible threshold; if no threshold
   is eligible, keep 4.2.

Demo output:

| Entropy threshold | Queries flagged | Distinct sources | TXT/ANY flagged | A/other flagged |
|---|---|---|---|---|
| 4.2 | 48 | 2 | 30 | 18 |
| 4.4 | 43 | 2 | 30 | 13 |
| 4.6 | 31 | 2 | 30 | 1 |
| 4.8 (recommended) | 30 | 1 | 30 | 0 |
| 5.0 | 30 | 1 | 30 | 0 |

Result: **4.8** removes all 18 benign A-record flags while retaining all 30 TXT
tunnel queries. To apply it, pass `entropy_thresh=4.8` to `DNSIds` in
`victim/capture.py` (it is a constructor argument, not currently a CLI flag).

## 5. Allowlist schema and matching

File format:

```json
{
  "version": 1,
  "entries": [
    {
      "src_ip": "10.0.0.20",
      "category": "DNS_TUNNEL",
      "qname_suffix": "cdn.example.net",
      "max_score": 4.0,
      "reason": "Known telemetry/CDN endpoint in demo pcap (false positive example)"
    }
  ]
}
```

A plain JSON list of entries is also accepted. Matching happens in
`RuleEngine._match_allowlist` after `min_score` and cooldown checks:

| Field | Required | Semantics |
|---|---|---|
| `src_ip` | no | exact source IP |
| `category` | no | exact detection category |
| `qname_suffix` | no | `evidence.qname` ends with suffix, case-insensitive |
| `qname` | no | exact `evidence.qname`, case-insensitive |
| `max_score` | no | suppress only if finding `score <= max_score` |

All specified fields must match. Omitting a field makes it a wildcard. An entry
with no fields would match everything, so always constrain at least one field
and set a `max_score` for bounded suppression.

Example: `victim/allowlist.example.json` suppresses the demo CDN false positive
up to score 4.0. If `10.0.0.20` suddenly produces a score 4.8 tunnel, the alert
still fires.

### Suppression audit trail

Every matched finding is inserted into the `suppressions` table:

```text
ts, time, ts_iso, category, src_ip, dst_ip, score, reason, detail
```

- Console prints one `[SUPPRESSED]` line per unique
  `(src_ip, category, reason)`.
- Capture summary reports total suppressed findings and unique rule matches.
- HTML report includes a suppressions table and count.
- `fp_analysis.py` lists stored suppressions.
- Grafana includes a suppressions panel and count.

## 6. JSON report structure

`--format json` writes:

```json
{
  "generated": "2026-12-21T04:04:11+00:00",
  "alerts": 4,
  "dns_queries": 56,
  "groups": [
    {
      "src_ip": "10.0.0.20",
      "category": "DNS_TUNNEL",
      "alerts": 1,
      "avg_score": 2.57,
      "max_score": 2.57,
      "max_severity": "medium",
      "max_risk": 66,
      "verdict": "likely false positive (benign domain suffix)"
    }
  ],
  "candidates": [
    {
      "src_ip": "10.0.0.20",
      "category": "DNS_TUNNEL",
      "alerts": 1,
      "avg_score": 2.57,
      "max_score": 2.57,
      "reason": "High-entropy queries to known/benign suffix cdn.example.net",
      "sample_qnames": ["..."],
      "allowlist": {"...": "..."}
    }
  ],
  "suggestions": [],
  "threshold_simulation": [],
  "recommended_entropy_threshold": 4.8,
  "suppressions": []
}
```

## 7. Tuning workflow

1. Capture a representative baseline plus attack traffic (`--log` and SQLite).
2. Run `fp_analysis.py` and review candidate groups against the alert/evidence
   timeline (use `incident_report.py`).
3. Decide between:
   - **Raise `entropy_thresh`** if the simulation shows noise drops without
     losing TXT/ANY detections (demo: 4.8).
   - **Allowlist a benign suffix/source** with a bounded `max_score` if the
     traffic is legitimately expected (demo: `cdn.example.net` from
     `10.0.0.20` up to score 4.0).
   - **Tighten detector thresholds** in `DNSIds`/`PortScanIds` if a category is
     generally noisy.
4. Re-run capture with the allowlist and compare alert and suppression counts.
5. Document the exception and periodically review allowlist entries and
   suppressions for drift or abuse.

## 8. Limitations

- Heuristics can misclassify a real tunnel on an allowlisted domain; bounded
  `max_score` mitigates but does not eliminate this.
- Benign suffix detection depends on the built-in suffix list and exact
  `qname_suffix`/`qname` matching; it does not consult threat intelligence.
- The threshold simulation is simplified (missing label length, rate and
  unique-name features) and uses stored observations only.
- Allowlists are local JSON files; there is no central management or expiry.
- Suppressed findings are stored for every matching finding, so high-volume
  benign traffic can grow the `suppressions` table; retention/rotation is not
  implemented.
