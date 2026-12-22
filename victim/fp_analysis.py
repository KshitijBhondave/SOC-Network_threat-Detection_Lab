#!/usr/bin/env python3
import argparse
import datetime
import json
import math
from collections import defaultdict

from db import DB

BENIGN_SUFFIXES = [
    "cdn.example.net",
    "akamaiedge.net",
    "akamai.net",
    "cloudfront.net",
    "amazonaws.com",
    "googleusercontent.com",
    "fastly.net",
    "edgekey.net",
    "azureedge.net",
]

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
THRESHOLDS = (4.2, 4.4, 4.6, 4.8, 5.0)


def benign_suffix(qname):
    q = (qname or "").lower()
    for suffix in BENIGN_SUFFIXES:
        if q.endswith(suffix):
            return suffix
    return None


def simplified_score(row, threshold):
    score = 0.0
    ent = row["entropy"] or 0.0
    if ent >= threshold:
        score += 1.0 + min((ent - threshold) / 2.0, 2.0)
    if (row["name_len"] or 0) >= 40:
        score += 0.75
    if (row["qtype"] or "") in ("TXT", "ANY"):
        score += 0.5
    return score


def analyze(db):
    alerts = [dict(r) for r in db.all_alerts()]
    dns_rows = db.dns_all()
    groups = defaultdict(list)
    for a in alerts:
        groups[(a.get("src_ip"), a.get("category"))].append(a)

    related = {}
    for a in alerts:
        if a.get("category") != "DNS_TUNNEL":
            continue
        key = (a.get("src_ip"), a.get("ts"))
        rows = db.dns_near(a.get("src_ip"), a.get("ts"), radius=60.0, limit=10)
        related[key] = [dict(r) for r in rows]

    group_stats = []
    suggestions = []
    candidates = []

    for (src, category), rows in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        scores = [float(r.get("score") or 0.0) for r in rows]
        avg_score = sum(scores) / len(scores)
        max_score = max(scores)
        max_sev = max((r.get("severity") or "low" for r in rows), key=lambda s: SEV_RANK.get(s, 0))
        max_risk = max(int(r.get("risk") or 0) for r in rows)
        matched_suffixes = defaultdict(list)
        for a in rows:
            if a.get("category") != "DNS_TUNNEL":
                continue
            for q in related.get((a.get("src_ip"), a.get("ts")), []):
                suffix = benign_suffix(q["qname"])
                if suffix:
                    matched_suffixes[suffix].append(q)
        verdict = "monitor"
        if matched_suffixes:
            verdict = "likely false positive (benign domain suffix)"
            for suffix, qrows in matched_suffixes.items():
                entry = {
                    "src_ip": src,
                    "category": category,
                    "qname_suffix": suffix,
                    "max_score": min(5.0, round(max_score + 0.5, 2)),
                    "reason": "Benign domain suffix %s triggered DNS_TUNNEL from %s; suppress lower-confidence matches" % (suffix, src),
                }
                suggestions.append(entry)
                candidates.append({
                    "src_ip": src, "category": category, "alerts": len(rows),
                    "avg_score": round(avg_score, 2), "max_score": round(max_score, 2),
                    "reason": "High-entropy queries to known/benign suffix %s" % suffix,
                    "sample_qnames": [q["qname"] for q in qrows[:5]],
                    "allowlist": entry,
                })
        if len(rows) >= 2 and avg_score < 3.2 and not matched_suffixes:
            verdict = "likely false positive (repeated low confidence)"
            entry = {
                "src_ip": src,
                "category": category,
                "max_score": min(5.0, round(avg_score + 0.5, 2)),
                "reason": "Repeated low-confidence alerts from %s (avg score %.2f); tune max_score" % (src, avg_score),
            }
            suggestions.append(entry)
            candidates.append({
                "src_ip": src, "category": category, "alerts": len(rows),
                "avg_score": round(avg_score, 2), "max_score": round(max_score, 2),
                "reason": "Repeated low-confidence alerts (avg score below 3.2)",
                "sample_qnames": [],
                "allowlist": entry,
            })
        elif not matched_suffixes and avg_score >= 3.2:
            verdict = "probable true positive"
        group_stats.append({
            "src_ip": src, "category": category, "alerts": len(rows),
            "avg_score": round(avg_score, 2), "max_score": round(max_score, 2),
            "max_severity": max_sev, "max_risk": max_risk, "verdict": verdict,
        })

    deduped = []
    seen = set()
    for entry in suggestions:
        key = (entry.get("src_ip"), entry.get("category"),
               entry.get("qname_suffix"), entry.get("max_score"))
        if key not in seen:
            seen.add(key)
            deduped.append(entry)

    simulation = []
    for threshold in THRESHOLDS:
        flagged = [r for r in dns_rows if simplified_score(r, threshold) >= 1.5]
        txt_flagged = sum(1 for r in flagged if (r["qtype"] or "") in ("TXT", "ANY"))
        simulation.append({
            "threshold": threshold,
            "queries_flagged": len(flagged),
            "distinct_sources": len({r["src_ip"] for r in flagged}),
            "txt_any_flagged": txt_flagged,
            "a_other_flagged": len(flagged) - txt_flagged,
        })
    base_txt = simulation[0]["txt_any_flagged"] if simulation else 0
    eligible = [s for s in simulation
                if base_txt == 0 or s["txt_any_flagged"] >= math.ceil(0.9 * base_txt)]
    zero_noise = [s for s in eligible if s["a_other_flagged"] == 0]
    if zero_noise:
        recommended = min(s["threshold"] for s in zero_noise)
    elif eligible:
        recommended = max(s["threshold"] for s in eligible)
    else:
        recommended = 4.2

    suppressions = [dict(r) for r in db.suppressions()]
    return {
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "alerts": len(alerts),
        "dns_queries": len(dns_rows),
        "groups": group_stats,
        "candidates": candidates,
        "suggestions": deduped,
        "threshold_simulation": simulation,
        "recommended_entropy_threshold": recommended,
        "suppressions": suppressions,
    }


def render_markdown(rep, db_path):
    lines = [
        "# False-Positive Analysis & Detection Tuning Report",
        "",
        "Generated: %s  " % rep["generated"],
        "Database: `%s`" % db_path,
        "",
        "## Summary",
        "",
        "- Alerts analyzed: %d" % rep["alerts"],
        "- DNS queries analyzed: %d" % rep["dns_queries"],
        "- Suspected false-positive groups: %d" % len(rep["candidates"]),
        "- Allowlist suggestions: %d" % len(rep["suggestions"]),
        "- Stored allowlist suppressions: %d" % len(rep["suppressions"]),
        "- Recommended entropy threshold: %.2f" % rep["recommended_entropy_threshold"],
        "",
        "## Alert groups by source and category",
        "",
        "| Source | Category | Alerts | Avg score | Max score | Max severity | Risk | Verdict |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for g in rep["groups"]:
        lines.append("| %s | %s | %d | %.2f | %.2f | %s | %d | %s |" % (
            g["src_ip"], g["category"], g["alerts"], g["avg_score"], g["max_score"],
            g["max_severity"], g["max_risk"], g["verdict"]))
    lines += ["", "## Suspected false positives", ""]
    if not rep["candidates"]:
        lines.append("_No false-positive candidates detected._")
        lines.append("")
    for idx, c in enumerate(rep["candidates"], 1):
        lines += [
            "### %d. %s / %s" % (idx, c["src_ip"], c["category"]),
            "",
            "- Alerts: %d (avg score %.2f, max score %.2f)" % (
                c["alerts"], c["avg_score"], c["max_score"]),
            "- Reason: %s" % c["reason"],
        ]
        if c["sample_qnames"]:
            lines.append("- Sample queries: `%s`" % "`, `".join(c["sample_qnames"]))
        lines.append("- Suggested allowlist entry: `%s`" % json.dumps(c["allowlist"]))
        lines.append("")
    lines += [
        "## Entropy threshold tuning simulation",
        "",
        "Simplified re-scoring of stored DNS queries (entropy + name length + qtype) at `min_score=1.5`:",
        "",
        "| Entropy threshold | Queries flagged | Distinct sources | TXT/ANY flagged | A/other flagged |",
        "|---|---|---|---|---|",
    ]
    for s in rep["threshold_simulation"]:
        marker = " (recommended)" if s["threshold"] == rep["recommended_entropy_threshold"] else ""
        lines.append("| %.1f%s | %d | %d | %d | %d |" % (
            s["threshold"], marker, s["queries_flagged"], s["distinct_sources"],
            s["txt_any_flagged"], s["a_other_flagged"]))
    lines += [
        "",
        ("The smallest threshold that removes A/other noise while keeping at least 90%% "
         "of TXT/ANY-flagged queries is **%.2f** (current detector default is 4.2). "
         "Raise `entropy_thresh` in `detectors/dns_ids.py` to reduce high-entropy "
         "A-record false positives without losing TXT/ANY tunnel coverage.") % rep["recommended_entropy_threshold"],
        "",
        "## Existing allowlist suppressions",
        "",
    ]
    if rep["suppressions"]:
        lines += ["| Time | Category | Source | Score | Reason | Detail |", "|---|---|---|---|---|---|"]
        for s in rep["suppressions"][:50]:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                s["time"], s["category"], s["src_ip"], s["score"],
                str(s["reason"]).replace("|", "\\|"), str(s["detail"]).replace("|", "\\|")))
    else:
        lines.append("_No suppressions recorded in this database yet._")
    lines += [
        "",
        "## Suggested allowlist",
        "",
        "```json",
        json.dumps({"version": 1, "entries": rep["suggestions"]}, indent=2),
        "```",
        "",
    ]
    return "\n".join(lines)


def write_allowlist(path, suggestions, append):
    entries = []
    if append:
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            entries = doc.get("entries", []) if isinstance(doc, dict) else doc
        except (FileNotFoundError, json.JSONDecodeError):
            entries = []
    existing = {(e.get("src_ip"), e.get("category"), e.get("qname_suffix"), e.get("max_score"))
                for e in entries}
    added = 0
    for entry in suggestions:
        key = (entry.get("src_ip"), entry.get("category"),
               entry.get("qname_suffix"), entry.get("max_score"))
        if key not in existing:
            entries.append(entry)
            added += 1
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "entries": entries}, fh, indent=2)
        fh.write("\n")
    return added, len(entries)


def main():
    ap = argparse.ArgumentParser(description="False-positive analysis and detection tuning recommendations")
    ap.add_argument("--db", default="ids.db")
    ap.add_argument("--out", default="fp_analysis.md")
    ap.add_argument("--format", choices=("md", "json"), default="md")
    ap.add_argument("--write-allowlist", help="write/merge suggested entries into this allowlist JSON")
    ap.add_argument("--append-allowlist", action="store_true",
                    help="merge with existing entries in --write-allowlist instead of replacing")
    args = ap.parse_args()

    db = DB(args.db)
    rep = analyze(db)
    db.close()

    if args.format == "json":
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2, default=str)
            fh.write("\n")
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(rep, args.db))
    print("[+] FP analysis written to %s (%d candidate group(s), %d suggestion(s), recommended entropy=%.2f)" % (
        args.out, len(rep["candidates"]), len(rep["suggestions"]),
        rep["recommended_entropy_threshold"]))
    if args.write_allowlist:
        added, total = write_allowlist(args.write_allowlist, rep["suggestions"], args.append_allowlist)
        print("[+] allowlist %s: %d entry(ies) added, %d total" % (
            args.write_allowlist, added, total))


if __name__ == "__main__":
    main()
