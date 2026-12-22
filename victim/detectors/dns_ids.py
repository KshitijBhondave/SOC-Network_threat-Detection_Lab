import math
from collections import deque


class DNSIds:
    def __init__(self, window=10.0, entropy_thresh=4.2, length_thresh=40, label_thresh=30, rate_thresh=15):
        self.window = window
        self.entropy_thresh = entropy_thresh
        self.length_thresh = length_thresh
        self.label_thresh = label_thresh
        self.rate_thresh = rate_thresh
        self.state = {}

    @staticmethod
    def shannon(name):
        if not name:
            return 0.0
        counts = {}
        for ch in name:
            counts[ch] = counts.get(ch, 0) + 1
        n = len(name)
        h = 0.0
        for c in counts.values():
            p = c / n
            h -= p * math.log2(p)
        return h

    def analyze(self, ev):
        now = ev["ts"]
        src = ev["src"]
        st = self.state.setdefault(src, {"times": deque(), "names": set()})
        st["times"].append(now)
        while st["times"] and now - st["times"][0] > self.window:
            st["times"].popleft()
        if not st["times"]:
            st["names"] = set()
        qname = ev["qname"]
        st["names"].add(qname)

        ent = self.shannon(qname)
        label_len = max((len(l) for l in qname.split(".")), default=0)
        rate = len(st["times"])

        obs = {
            "kind": "dns_query", "ts": now, "src": src,
            "qname": qname, "qtype": ev.get("qtype_name", ""),
            "entropy": round(ent, 3), "name_len": len(qname),
        }

        score = 0.0
        if ent >= self.entropy_thresh:
            score += 1.0 + min((ent - self.entropy_thresh) / 2.0, 2.0)
        if len(qname) >= self.length_thresh:
            score += 0.75
        if label_len >= self.label_thresh:
            score += 0.75
        if rate >= self.rate_thresh:
            score += 1.0
        if ev.get("qtype_name") in ("TXT", "ANY"):
            score += 0.5
        if len(st["names"]) >= 25 and score >= 1.5:
            score += 1.0

        findings = []
        if score >= 1.5:
            findings.append({
                "category": "DNS_TUNNEL",
                "score": round(score, 2),
                "ts": now, "src": src, "dst": ev["dst"],
                "detail": "entropy=%.2f name_len=%d label_len=%d rate=%d qtype=%s" % (
                    ent, len(qname), label_len, rate, ev.get("qtype_name", "")),
                "evidence": {
                    "qname": qname,
                    "qtype": ev.get("qtype_name", ""),
                    "entropy": round(ent, 3),
                    "name_len": len(qname),
                    "label_len": label_len,
                    "rate": rate,
                    "unique_names": len(st["names"]),
                },
            })
        return obs, findings
