MITRE_ATTACK = {
    "DNS_TUNNEL": {
        "technique_id": "T1071.004",
        "technique": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "secondary": [
            {
                "technique_id": "T1048.003",
                "technique": "Exfiltration Over Alternative Protocol",
                "tactic": "Exfiltration",
            },
        ],
        "description": "Data encoded in DNS queries/responses to bypass egress filtering.",
        "recommended_actions": [
            "Isolate the source host from the network pending investigation.",
            "Block the tunnel domain(s) at the DNS resolver and inspect passive DNS.",
            "Estimate exfiltrated volume and identify which files/credentials were sent.",
            "Review DNS logs for other sessions from the same source or session IDs.",
            "Reset credentials for accounts used on the host if sensitive data moved.",
        ],
    },
    "PORT_SCAN": {
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "tactic": "Discovery",
        "secondary": [
            {
                "technique_id": "T1595.001",
                "technique": "Active Scanning: Scanning IP Blocks",
                "tactic": "Reconnaissance",
            },
        ],
        "description": "Systematic probing of TCP ports to enumerate reachable services.",
        "recommended_actions": [
            "Identify the scanning host and verify whether it is an approved scanner.",
            "Correlate the scan window with firewall, IDS and authentication logs.",
            "Block the source at the perimeter if it is not an authorised asset.",
            "Check scanned services for follow-on exploitation attempts.",
        ],
    },
    "SYN_FLOOD": {
        "technique_id": "T1498.001",
        "technique": "Network Denial of Service: Direct Network Flood",
        "tactic": "Impact",
        "secondary": [
            {
                "technique_id": "T1046",
                "technique": "Network Service Discovery",
                "tactic": "Discovery",
            },
        ],
        "description": "High-rate SYN traffic intended to exhaust connection state.",
        "recommended_actions": [
            "Confirm service availability and check backlog/CPU on the target.",
            "Enable SYN cookies and rate-limit the offending source.",
            "Block the source upstream if the flood persists.",
            "Correlate with a simultaneous port scan from the same source.",
        ],
    },
}

UNKNOWN = {
    "technique_id": "T0000",
    "technique": "Unmapped",
    "tactic": "Unmapped",
    "secondary": [],
    "description": "No ATT&CK mapping defined for this detection category.",
    "recommended_actions": ["Triage manually and update the ATT&CK mapping."],
}


def lookup(category):
    return MITRE_ATTACK.get(category, UNKNOWN)


def enrich(category):
    m = lookup(category)
    return {
        "mitre_id": m["technique_id"],
        "mitre_technique": m["technique"],
        "mitre_tactic": m["tactic"],
        "mitre_secondary": list(m.get("secondary", [])),
    }


def recommended_actions(category):
    return list(lookup(category).get("recommended_actions", []))
