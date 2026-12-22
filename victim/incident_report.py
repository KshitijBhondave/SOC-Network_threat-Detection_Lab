#!/usr/bin/env python3
import argparse
import datetime
import html
from collections import defaultdict

from db import DB
from mitre import lookup
from rule_engine import iso_utc

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
PRIORITY_RANK = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}


def normalize(row):
    a = dict(row)
    a["severity"] = a.get("severity") or "low"
    a["priority"] = a.get("priority") or "P4"
    a["risk"] = a.get("risk") or 0
    a["ts_iso"] = a.get("ts_iso") or iso_utc(a["ts"])
    m = lookup(a["category"])
    a["mitre_id"] = a.get("mitre_id") or m["technique_id"]
    a["mitre_technique"] = a.get("mitre_technique") or m["technique"]
    a["mitre_tactic"] = a.get("mitre_tactic") or m["tactic"]
    return a


def group_incidents(alerts, gap):
    by_key = defaultdict(list)
    for a in alerts:
        by_key[(a["src_ip"], a["category"])].append(a)
    incidents = []
    for key, rows in by_key.items():
        rows.sort(key=lambda r: r["ts"])
        current = [rows[0]]
        for r in rows[1:]:
            if r["ts"] - current[-1]["ts"] <= gap:
                current.append(r)
            else:
                incidents.append(current)
                current = [r]
        incidents.append(current)
    incidents.sort(key=lambda inc: inc[0]["ts"])
    return incidents


def max_by(rows, key, rank):
    best = max(rows, key=lambda r: rank.get(r[key], 0))
    return best[key]


def build(db, raw_alerts, gap, src_filter, category_filter, min_severity, max_incidents):
    alerts = [normalize(r) for r in raw_alerts]
    if src_filter:
        alerts = [a for a in alerts if a["src_ip"] == src_filter]
    if category_filter:
        alerts = [a for a in alerts if a["category"] == category_filter]
    incidents = group_incidents(alerts, gap)
    incidents = [inc for inc in incidents
                 if SEV_RANK[max_by(inc, "severity", SEV_RANK)] >= SEV_RANK[min_severity]]
    incidents = incidents[:max_incidents]

    enriched = []
    for inc in incidents:
        start, end = inc[0]["ts"], inc[-1]["ts"]
        src_ips = sorted({a["src_ip"] for a in inc})
        dst_ips = sorted({a["dst_ip"] for a in inc})
        category = inc[0]["category"]
        m = lookup(category)
        evidence = []
        for src in src_ips:
            radius = max(60.0, (end - start) + 60.0)
            if category == "DNS_TUNNEL":
                rows = db.dns_near(src, start, radius=radius, limit=20)
                evidence.append(("dns", src, rows))
            else:
                rows = db.port_near(src, start, radius=radius, limit=60)
                evidence.append(("port", src, rows))
        enriched.append({
            "alerts": inc,
            "start": start,
            "end": end,
            "start_iso": iso_utc(start),
            "end_iso": iso_utc(end),
            "duration": end - start,
            "category": category,
            "severity": max_by(inc, "severity", SEV_RANK),
            "priority": max_by(inc, "priority", PRIORITY_RANK),
            "risk": max(a["risk"] for a in inc),
            "src_ips": src_ips,
            "dst_ips": dst_ips,
            "count": len(inc),
            "mitre": m,
            "evidence": evidence,
        })

    for idx, inc in enumerate(enriched, 1):
        stamp = datetime.datetime.fromtimestamp(
            inc["start"], datetime.timezone.utc).strftime("%Y%m%d")
        inc["id"] = "INC-%s-%03d" % (stamp, idx)
    return enriched


def evidence_rows_html(kind, src, rows):
    if kind == "dns":
        body = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html.escape(str(r["time"])), html.escape(src), html.escape(str(r["qname"])),
                html.escape(str(r["qtype"])), html.escape(str(r["entropy"])))
            for r in rows)
        return ("<h4>DNS evidence from %s</h4><table><tr><th>time</th><th>src</th>"
                "<th>qname</th><th>qtype</th><th>entropy</th></tr>%s</table>" % (
                    html.escape(src), body)) if rows else \
            "<p><i>no DNS evidence stored for %s</i></p>" % html.escape(src)
    ports = sorted({r["dst_port"] for r in rows})
    body = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            html.escape(str(r["time"])), html.escape(src), html.escape(str(r["dst_port"])),
            html.escape(str(r["flags"])))
        for r in rows[:40])
    head = ("<h4>Port evidence from %s (%d events, %d unique ports)</h4>"
            "<p>ports: %s</p>" % (html.escape(src), len(rows), len(ports),
                                  html.escape(", ".join(str(p) for p in ports[:40]))))
    if not rows:
        return "<p><i>no port evidence stored for %s</i></p>" % html.escape(src)
    return head + ("<table><tr><th>time</th><th>src</th><th>dst port</th><th>flags</th></tr>"
                   "%s</table>" % body)


def render_html(incidents, db_path, generated, gap):
    total = len(incidents)
    urgent = sum(1 for i in incidents if i["priority"] in ("P1", "P2"))
    techniques = sorted({i["mitre"]["technique_id"] for i in incidents})
    sources = sorted({s for i in incidents for s in i["src_ips"]})
    cards = (
        '<div class="card"><b>%d</b><br>incidents</div>'
        '<div class="card"><b>%d</b><br>P1/P2 incidents</div>'
        '<div class="card"><b>%d</b><br>ATT&amp;CK techniques</div>'
        '<div class="card"><b>%d</b><br>source hosts</div>' % (
            total, urgent, len(techniques), len(sources)))

    summary_rows = "".join(
        "<tr><td><a href=\"#%s\">%s</a></td><td>%s</td><td class=\"%s\">%s / %s</td>"
        "<td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>" % (
            html.escape(i["id"]), html.escape(i["id"]), html.escape(i["start_iso"]),
            i["severity"], html.escape(i["severity"]), html.escape(i["priority"]),
            html.escape(i["category"]), html.escape(", ".join(i["src_ips"])),
            html.escape(", ".join(i["dst_ips"])), i["count"], i["risk"])
        for i in incidents)

    sections = []
    for inc in incidents:
        m = inc["mitre"]
        secondary = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html.escape(s["technique_id"]), html.escape(s["technique"]),
                html.escape(s["tactic"]))
            for s in m.get("secondary", []))
        timeline = "".join(
            "<tr><td>%s</td><td class=\"%s\">%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html.escape(a["ts_iso"]), a["severity"], html.escape(a["severity"]),
                html.escape(a["priority"]), html.escape(a["category"]),
                html.escape(str(a["score"])), html.escape(str(a["risk"])),
                html.escape(a["detail"]))
            for a in inc["alerts"])
        evidence = "".join(evidence_rows_html(kind, src, rows)
                           for kind, src, rows in inc["evidence"])
        actions = "".join("<li>%s</li>" % html.escape(x)
                          for x in m.get("recommended_actions", []))
        sections.append("""
<h2 id="{id}">{id} - {category} on {src}</h2>
<table>
<tr><th>Start (UTC)</th><td>{start}</td><th>End (UTC)</th><td>{end}</td></tr>
<tr><th>Duration</th><td>{duration:.1f}s</td><th>Alerts</th><td>{count}</td></tr>
<tr><th>Severity</th><td class="{sev}">{sev} / {priority}</td><th>Max risk</th><td>{risk}/100</td></tr>
<tr><th>Source IP(s)</th><td>{src}</td><th>Destination IP(s)</th><td>{dst}</td></tr>
<tr><th>ATT&amp;CK technique</th><td>{tid} - {technique}</td><th>Tactic</th><td>{tactic}</td></tr>
</table>
<p><b>Threat assessment:</b> {description}</p>
<h3>ATT&amp;CK mapping</h3>
<table><tr><th>technique id</th><th>technique</th><th>tactic</th></tr>
<tr><td>{tid}</td><td>{technique}</td><td>{tactic}</td></tr>{secondary}</table>
<h3>Alert timeline</h3>
<table><tr><th>utc</th><th>severity</th><th>priority</th><th>category</th>
<th>score</th><th>risk</th><th>detail</th></tr>{timeline}</table>
<h3>Evidence</h3>
{evidence}
<h3>Recommended actions</h3>
<ol>{actions}</ol>
<h3>Analyst notes</h3>
<pre>Analyst: \nStatus: open\nFindings:\nContainment / eradication:\nFollow-up:</pre>
""".format(
            id=html.escape(inc["id"]), category=html.escape(inc["category"]),
            src=html.escape(", ".join(inc["src_ips"])),
            dst=html.escape(", ".join(inc["dst_ips"])),
            start=html.escape(inc["start_iso"]), end=html.escape(inc["end_iso"]),
            duration=inc["duration"], count=inc["count"],
            sev=inc["severity"], priority=inc["priority"], risk=inc["risk"],
            tid=html.escape(m["technique_id"]), technique=html.escape(m["technique"]),
            tactic=html.escape(m["tactic"]), description=html.escape(m["description"]),
            secondary=secondary, timeline=timeline, evidence=evidence, actions=actions))

    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Incident Investigation Report</title><style>
body {{ font-family: 'DejaVu Sans', sans-serif; margin: 24px; background: #0f1115; color: #dde3ea; }}
h1 {{ color: #58a6ff; }} h2 {{ color: #9ecbff; border-bottom: 1px solid #2b313b; padding-bottom: 4px; margin-top: 36px; }}
h3 {{ color: #d2a8ff; }} h4 {{ color: #9ecbff; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0 20px; font-size: 13px; }}
th, td {{ border: 1px solid #2b313b; padding: 6px 10px; text-align: left; }}
th {{ background: #1c2129; color: #58a6ff; }}
tr:nth-child(even) {{ background: #15181f; }}
.critical, .p1 {{ color: #ff7b72; font-weight: bold; }} .high, .p2 {{ color: #f2cc60; }}
.medium, .p3 {{ color: #58a6ff; }} .low, .p4 {{ color: #7ee787; }}
.card {{ display: inline-block; background: #1c2129; border: 1px solid #2b313b; border-radius: 6px;
        padding: 12px 20px; margin: 0 10px 16px 0; }}
.card b {{ font-size: 22px; color: #58a6ff; }}
pre {{ background: #15181f; border: 1px solid #2b313b; padding: 12px; }}
a {{ color: #58a6ff; }}
</style></head><body>
<h1>Incident Investigation Report</h1>
<p>Generated {generated} | database: {db} | grouping gap: {gap}s</p>
{cards}
<h2>Executive summary</h2>
<table><tr><th>incident</th><th>start (utc)</th><th>severity / priority</th>
<th>category</th><th>source</th><th>destination</th><th>alerts</th><th>risk</th></tr>
{summary_rows}</table>
{sections}
</body></html>
""".format(generated=html.escape(generated), db=html.escape(db_path),
           gap=html.escape(str(gap)), cards=cards, summary_rows=summary_rows,
           sections="".join(sections))


def render_markdown(incidents, db_path, generated, gap):
    lines = [
        "# Incident Investigation Report",
        "",
        "Generated: %s  " % generated,
        "Database: `%s`  " % db_path,
        "Grouping gap: %ds" % gap,
        "",
        "## Executive summary",
        "",
        "| Incident | Start (UTC) | Severity / Priority | Category | Source | Destination | Alerts | Risk |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for inc in incidents:
        lines.append("| %s | %s | %s / %s | %s | %s | %s | %d | %d |" % (
            inc["id"], inc["start_iso"], inc["severity"], inc["priority"],
            inc["category"], ", ".join(inc["src_ips"]), ", ".join(inc["dst_ips"]),
            inc["count"], inc["risk"]))
    for inc in incidents:
        m = inc["mitre"]
        lines += [
            "",
            "## %s - %s on %s" % (inc["id"], inc["category"], ", ".join(inc["src_ips"])),
            "",
            "- Start (UTC): %s" % inc["start_iso"],
            "- End (UTC): %s" % inc["end_iso"],
            "- Duration: %.1fs" % inc["duration"],
            "- Alerts: %d" % inc["count"],
            "- Severity / priority: %s / %s" % (inc["severity"], inc["priority"]),
            "- Max risk: %d/100" % inc["risk"],
            "- Source IP(s): %s" % ", ".join(inc["src_ips"]),
            "- Destination IP(s): %s" % ", ".join(inc["dst_ips"]),
            "- ATT&CK: %s - %s (%s)" % (m["technique_id"], m["technique"], m["tactic"]),
            "",
            "**Threat assessment:** %s" % m["description"],
            "",
            "### ATT&CK mapping",
            "",
            "| Technique | Technique name | Tactic |",
            "|---|---|---|",
            "| %s | %s | %s |" % (m["technique_id"], m["technique"], m["tactic"]),
        ]
        for s in m.get("secondary", []):
            lines.append("| %s | %s | %s |" % (
                s["technique_id"], s["technique"], s["tactic"]))
        lines += ["", "### Alert timeline", "",
                  "| UTC | Severity | Priority | Category | Score | Risk | Detail |",
                  "|---|---|---|---|---|---|---|"]
        for a in inc["alerts"]:
            lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                a["ts_iso"], a["severity"], a["priority"], a["category"],
                a["score"], a["risk"], a["detail"].replace("|", "\\|")))
        lines += ["", "### Evidence", ""]
        for kind, src, rows in inc["evidence"]:
            if kind == "dns":
                lines += ["**DNS evidence from %s**" % src, "",
                          "| Time | QNAME | QTYPE | Entropy |", "|---|---|---|---|"]
                for r in rows:
                    lines.append("| %s | `%s` | %s | %s |" % (
                        r["time"], r["qname"], r["qtype"], r["entropy"]))
                if not rows:
                    lines.append("| - | no DNS evidence stored | - | - |")
            else:
                ports = sorted({r["dst_port"] for r in rows})
                lines += ["**Port evidence from %s** (%d events, %d unique ports)" % (
                    src, len(rows), len(ports)), "",
                    "Ports: `%s`" % ", ".join(str(p) for p in ports[:40]), ""]
        lines += ["### Recommended actions", ""]
        for action in m.get("recommended_actions", []):
            lines.append("- %s" % action)
        lines += ["", "### Analyst notes", "",
                  "```",
                  "Analyst: ",
                  "Status: open",
                  "Findings:",
                  "Containment / eradication:",
                  "Follow-up:",
                  "```", ""]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Generate SOC-style incident investigation reports from the IDS DB")
    ap.add_argument("--db", default="ids.db")
    ap.add_argument("--out", default="incidents.html")
    ap.add_argument("--format", choices=("html", "md"), default="html")
    ap.add_argument("--gap", type=int, default=900, help="seconds between alerts before a new incident starts")
    ap.add_argument("--src", help="filter by source IP")
    ap.add_argument("--category", help="filter by detection category")
    ap.add_argument("--min-severity", choices=("low", "medium", "high", "critical"), default="low")
    ap.add_argument("--max-incidents", type=int, default=25)
    args = ap.parse_args()

    db = DB(args.db)
    incidents = build(db, db.all_alerts(), args.gap, args.src, args.category,
                      args.min_severity, args.max_incidents)
    db.close()

    generated = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    if args.format == "md":
        doc = render_markdown(incidents, args.db, generated, args.gap)
    else:
        doc = render_html(incidents, args.db, generated, args.gap)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(doc)
    print("[+] %d incident(s) written to %s" % (len(incidents), args.out))


if __name__ == "__main__":
    main()
