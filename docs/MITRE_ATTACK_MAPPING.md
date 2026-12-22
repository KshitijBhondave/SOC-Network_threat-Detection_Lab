# MITRE ATT&CK Mapping

`victim/mitre.py` maps every detection category to a primary ATT&CK Enterprise
technique, optional secondary techniques and responder actions. The mapping is
propagated into every alert, SQLite, Splunk HEC events, HTML reports, incident
reports and the Grafana dashboard.

## 1. Mapping table

| IDS category | Primary technique | Tactic | Secondary techniques | Why it maps |
|---|---|---|---|---|
| `DNS_TUNNEL` | **T1071.004** Application Layer Protocol: DNS | Command and Control | **T1048.003** Exfiltration Over Alternative Protocol (Exfiltration) | Encoded data is exchanged through DNS queries/responses, a common C2 and exfiltration channel. |
| `PORT_SCAN` | **T1046** Network Service Discovery | Discovery | **T1595.001** Active Scanning: Scanning IP Blocks (Reconnaissance) | Systematic probing of destination ports to enumerate reachable services. |
| `SYN_FLOOD` | **T1498.001** Network Denial of Service: Direct Network Flood | Impact | **T1046** Network Service Discovery (Discovery) | High-rate SYN traffic can exhaust connection state and often accompanies scanning. |

Technique IDs refer to the MITRE ATT&CK Enterprise matrix. Always verify
against the current ATT&CK release when extending mappings.

## 2. Recommended responder actions

### `DNS_TUNNEL`

- Isolate the source host from the network pending investigation.
- Block the tunnel domain(s) at the DNS resolver and inspect passive DNS.
- Estimate exfiltrated volume and identify which files/credentials were sent.
- Review DNS logs for other sessions from the same source or session IDs.
- Reset credentials for accounts used on the host if sensitive data moved.

### `PORT_SCAN`

- Identify the scanning host and verify whether it is an approved scanner.
- Correlate the scan window with firewall, IDS and authentication logs.
- Block the source at the perimeter if it is not an authorised asset.
- Check scanned services for follow-on exploitation attempts.

### `SYN_FLOOD`

- Confirm service availability and check backlog/CPU on the target.
- Enable SYN cookies and rate-limit the offending source.
- Block the source upstream if the flood persists.
- Correlate with a simultaneous port scan from the same source.

## 3. Where the mapping appears

| Output | Fields |
|---|---|
| Console alert | `[mitre_id]` token, e.g. `[T1071.004]` |
| JSONL / webhook | `mitre_id`, `mitre_technique`, `mitre_tactic`, `mitre_secondary` |
| SQLite `alerts` | `mitre_id`, `mitre_technique`, `mitre_tactic` |
| Splunk HEC | Same fields inside `event`, plus `sourcetype=dns_ids:alert` |
| HTML report | MITRE ATT&CK coverage table and `mitre` column in alerts |
| Incident report | ATT&CK mapping table (primary + secondary), tactic and threat assessment |
| Grafana | ATT&CK coverage table panel |

## 4. Example alert

```json
{
  "category": "DNS_TUNNEL",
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

## 5. Extending the mapping

1. Add an entry in `MITRE_ATTACK` in `victim/mitre.py` using the same keys:
   `technique_id`, `technique`, `tactic`, `secondary`, `description`,
   `recommended_actions`.
2. Use the exact ATT&CK technique ID/name/tactic strings.
3. The rule engine calls `enrich(category)` automatically for every alert.
4. Incident reports call `lookup(category)` for the description, secondary
   techniques and actions.
5. Unknown categories fall back to `T0000` / `Unmapped` so alerts are never
   dropped.
