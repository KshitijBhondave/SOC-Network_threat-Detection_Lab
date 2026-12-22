import datetime
import json

from mitre import enrich

DEFAULT_RULES = {
    "DNS_TUNNEL": {"min_score": 2.0},
    "PORT_SCAN": {"min_score": 2.0},
    "SYN_FLOOD": {"min_score": 2.0},
}

CATEGORY_IMPACT = {
    "DNS_TUNNEL": 1.00,
    "SYN_FLOOD": 0.85,
    "PORT_SCAN": 0.70,
}

PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
PRIORITY_RANK = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}


def iso_utc(ts):
    return datetime.datetime.fromtimestamp(
        ts, datetime.timezone.utc
    ).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def risk_score(score, category):
    impact = CATEGORY_IMPACT.get(category, 0.5)
    normalized = min(max(score, 0.0), 5.0) / 5.0
    return int(round(normalized * 70.0 + impact * 30.0))


def severity_for(risk):
    if risk >= 85:
        return "critical"
    if risk >= 70:
        return "high"
    if risk >= 45:
        return "medium"
    return "low"


def priority_for(severity):
    return PRIORITY.get(severity, "P4")


def classify(score, category):
    risk = risk_score(score, category)
    severity = severity_for(risk)
    return {
        "risk": risk,
        "severity": severity,
        "priority": priority_for(severity),
    }


class RuleEngine:
    def __init__(self, rules=None, cooldown=30.0, allowlist=None):
        self.rules = rules or DEFAULT_RULES
        self.cooldown = cooldown
        self.allowlist = allowlist or []
        self.last = {}
        self.suppressed = []

    @staticmethod
    def load_allowlist(path):
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        if isinstance(doc, list):
            return doc
        return doc.get("entries", [])

    def _match_allowlist(self, finding):
        evidence = finding.get("evidence") or {}
        qname = (evidence.get("qname") or "").lower()
        for entry in self.allowlist:
            if entry.get("src_ip") and entry["src_ip"] != finding["src"]:
                continue
            if entry.get("category") and entry["category"] != finding["category"]:
                continue
            if entry.get("qname_suffix") and not qname.endswith(entry["qname_suffix"].lower()):
                continue
            if entry.get("qname") and qname != entry["qname"].lower():
                continue
            if entry.get("max_score") is not None and finding["score"] > entry["max_score"]:
                continue
            return entry
        return None

    def evaluate(self, findings):
        alerts, suppressed = [], []
        for f in findings:
            rule = self.rules.get(f["category"])
            if not rule or f["score"] < rule["min_score"]:
                continue
            key = (f["src"], f["category"])
            if f["ts"] - self.last.get(key, 0.0) < self.cooldown:
                continue
            entry = self._match_allowlist(f)
            if entry:
                suppressed.append({
                    "ts": f["ts"],
                    "ts_iso": iso_utc(f["ts"]),
                    "category": f["category"],
                    "src_ip": f["src"],
                    "dst_ip": f["dst"],
                    "score": round(f["score"], 2),
                    "reason": entry.get("reason", "allowlist match"),
                    "detail": f["detail"],
                })
                continue
            self.last[key] = f["ts"]
            cls = classify(f["score"], f["category"])
            alert = {
                "ts": f["ts"],
                "ts_iso": iso_utc(f["ts"]),
                "category": f["category"],
                "severity": cls["severity"],
                "priority": cls["priority"],
                "risk": cls["risk"],
                "score": round(f["score"], 2),
                "src_ip": f["src"],
                "dst_ip": f["dst"],
                "detail": f["detail"],
                "evidence": f.get("evidence", {}),
            }
            alert.update(enrich(f["category"]))
            alerts.append(alert)
        self.suppressed.extend(suppressed)
        return alerts, suppressed
