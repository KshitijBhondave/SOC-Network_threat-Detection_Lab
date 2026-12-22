#!/usr/bin/env python3
import argparse
import html

from db import DB

PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>IDS Report</title><style>
body {{ font-family: 'DejaVu Sans', sans-serif; margin: 24px; background: #0f1115; color: #dde3ea; }}
h1 {{ color: #58a6ff; }} h2 {{ color: #9ecbff; border-bottom: 1px solid #2b313b; padding-bottom: 4px; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0 24px; font-size: 13px; }}
th, td {{ border: 1px solid #2b313b; padding: 6px 10px; text-align: left; }}
th {{ background: #1c2129; color: #58a6ff; }}
tr:nth-child(even) {{ background: #15181f; }}
.critical, .p1 {{ color: #ff7b72; font-weight: bold; }} .high, .p2 {{ color: #f2cc60; }}
.medium, .p3 {{ color: #58a6ff; }} .low, .p4 {{ color: #7ee787; }}
.card {{ display: inline-block; background: #1c2129; border: 1px solid #2b313b; border-radius: 6px;
        padding: 12px 20px; margin: 0 10px 16px 0; }}
.card b {{ font-size: 22px; color: #58a6ff; }}
</style></head><body>
<h1>DNS Tunnel &amp; Port Scan IDS Report</h1>
<div class="card"><b>{packets}</b><br>packets seen</div>
<div class="card"><b>{alerts}</b><br>alerts raised</div>
<div class="card"><b>{dns_queries}</b><br>dns queries</div>
<div class="card"><b>{port_activity}</b><br>tcp events</div>
<div class="card"><b>{suppressed}</b><br>allowlist suppressions</div>
{severities}
{priorities}
<h2>MITRE ATT&amp;CK coverage</h2>
{mitre_coverage}
<h2>Top alert sources</h2>
{top_alert_sources}
<h2>Alerts</h2>
{alerts_table}
<h2>Allowlist suppressions (false-positive tuning)</h2>
{suppressions_table}
<h2>Packet mix</h2>
{packet_kinds}
<h2>Top traffic sources</h2>
{top_sources}
<h2>DNS queries by entropy (tunnel candidates on top)</h2>
{top_dns}
<h2>Recent port activity</h2>
{port_activity_table}
</body></html>
"""


def rows(cursor_result):
    return "".join(
        "<tr>%s</tr>" % "".join("<td>%s</td>" % html.escape(str(c)) for c in row)
        for row in cursor_result)


def table(headers, cursor_result):
    if not cursor_result:
        return "<p><i>none</i></p>"
    return "<table><tr>%s</tr>%s</table>" % (
        "".join("<th>%s</th>" % h for h in headers), rows(cursor_result))


def badges(counts, css_class=lambda value: value):
    if not counts:
        return ""
    return "".join(
        '<span class="card"><b class="%s">%d</b><br>%s</span>' % (
            css_class(value), n, html.escape(str(value)))
        for value, n in counts)


def main():
    ap = argparse.ArgumentParser(description="Generate an HTML report from the IDS SQLite database")
    ap.add_argument("--db", default="ids.db")
    ap.add_argument("--out", default="report.html")
    args = ap.parse_args()

    db = DB(args.db)
    s = db.stats()
    db.close()

    html_doc = PAGE.format(
        packets=s["packets"], alerts=s["alerts"],
        dns_queries=s["dns_queries"], port_activity=s["port_activity"],
        suppressed=s["suppressed"],
        severities=badges(s["severities"]),
        priorities=badges(s["priorities"], css_class=lambda p: p.lower()),
        mitre_coverage=table(
            ["technique id", "technique", "tactic", "alerts"], s["mitre_coverage"]),
        top_alert_sources=table(
            ["source ip", "category", "alerts", "avg score"], s["top_alert_sources"]),
        alerts_table=table(
            ["time", "utc", "category", "severity", "priority", "risk", "score",
             "src", "dst", "mitre", "detail"], s["alerts_table"]),
        suppressions_table=table(
            ["time", "category", "src", "score", "reason", "detail"], s["suppressions_table"]),
        packet_kinds=table(["kind", "count"], s["packet_kinds"]),
        top_sources=table(["source ip", "packets"], s["top_sources"]),
        top_dns=table(["time", "src", "qname", "qtype", "entropy"], s["top_dns"]),
        port_activity_table=table(["time", "src", "dst_port", "flags"], s["port_activity_table"]),
    )
    with open(args.out, "w") as f:
        f.write(html_doc)
    print("[+] report written to %s (%d alerts in db)" % (args.out, s["alerts"]))


if __name__ == "__main__":
    main()
