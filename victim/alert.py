import json
import sys
import time
import urllib.request

COLORS = {
    "critical": "\x1b[91m",
    "high": "\x1b[93m",
    "medium": "\x1b[96m",
    "low": "\x1b[92m",
    "reset": "\x1b[0m",
}


def format_alert(a, colored=True):
    local = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(a["ts"]))
    utc = a.get("ts_iso") or ""
    c = COLORS.get(a["severity"], "") if colored else ""
    r = COLORS["reset"] if colored else ""
    return ("[ALERT][%s/%s][%s/%s][%s][%s] risk=%s score=%s src=%s dst=%s : %s%s%s" % (
        local, utc, a.get("priority", "-"), a["severity"], a["category"],
        a.get("mitre_id", "-"), a.get("risk", "-"), a["score"],
        a["src_ip"], a["dst_ip"], c, a["detail"], r))


def emit(alerts, logfile=None, webhook=None, splunk=None, stream=None):
    out = stream or sys.stdout
    for a in alerts:
        out.write(format_alert(a) + "\n")
        out.flush()
        if logfile:
            with open(logfile, "a") as fh:
                fh.write(json.dumps(a, default=str) + "\n")
        if webhook:
            try:
                req = urllib.request.Request(
                    webhook, data=json.dumps(a, default=str).encode(),
                    headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=3)
            except Exception as e:
                out.write("  [webhook failed: %s]\n" % e)
        if splunk is not None:
            ok, info = splunk.send(a)
            if not ok:
                out.write("  [splunk HEC failed: %s]\n" % info)
