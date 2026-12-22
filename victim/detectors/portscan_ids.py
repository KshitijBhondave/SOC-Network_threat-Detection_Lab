from collections import deque


class PortScanIds:
    def __init__(self, window=10.0, syn_thresh=20, ports_thresh=20, hshake_thresh=8):
        self.window = window
        self.syn_thresh = syn_thresh
        self.ports_thresh = ports_thresh
        self.hshake_thresh = hshake_thresh
        self.state = {}

    def _get(self, src):
        st = self.state.setdefault(src, {
            "syn_times": deque(), "syn_ports": set(), "synack_ports": set(), "hshake": set(),
        })
        while st["syn_times"] and st["syn_times"][0] < self._now - self.window:
            st["syn_times"].popleft()
        if not st["syn_times"]:
            st["syn_ports"] = set()
        return st

    def analyze(self, ev):
        self._now = ev["ts"]
        kind = ev["kind"]
        if kind == "syn":
            src = ev["src"]
            st = self._get(src)
            st["syn_times"].append(ev["ts"])
            st["syn_ports"].add(ev["dport"])
            syns = len(st["syn_times"])
            ports = len(st["syn_ports"])
            obs = {
                "kind": "port_activity", "ts": ev["ts"], "src": src,
                "dst_port": ev["dport"], "flags": "S",
            }
            findings = []
            if syns >= self.syn_thresh:
                score = 1.0 + min(2.0, (syns - self.syn_thresh) / float(self.syn_thresh))
                findings.append({
                    "category": "SYN_FLOOD", "score": round(score, 2),
                    "ts": ev["ts"], "src": src, "dst": ev["dst"],
                    "detail": "%d SYNs in %.0fs" % (syns, self.window),
                    "evidence": {
                        "syn_count": syns,
                        "window": self.window,
                    },
                })
            if ports >= self.ports_thresh:
                score = 1.0 + min(2.0, (ports - self.ports_thresh) / float(self.ports_thresh))
                findings.append({
                    "category": "PORT_SCAN", "score": round(score, 2),
                    "ts": ev["ts"], "src": src, "dst": ev["dst"],
                    "detail": "%d unique ports probed (half-open/stealth scan)" % ports,
                    "evidence": {
                        "unique_ports": ports,
                        "ports_sample": sorted(st["syn_ports"])[:32],
                        "window": self.window,
                    },
                })
            return obs, findings
        if kind == "synack":
            st = self._get(ev["dst"])
            st["synack_ports"].add(ev["sport"])
            return None, []
        if kind == "ack":
            st = self._get(ev["dst"])
            if ev["sport"] in st["synack_ports"]:
                st["hshake"].add(ev["sport"])
            h = len(st["hshake"])
            if h >= self.hshake_thresh:
                score = 1.0 + min(2.0, (h - self.hshake_thresh) / float(self.hshake_thresh))
                return None, [{
                    "category": "PORT_SCAN", "score": round(score, 2),
                    "ts": ev["ts"], "src": ev["dst"], "dst": ev["src"],
                    "detail": "%d completed handshakes (full connect scan)" % h,
                    "evidence": {
                        "completed_handshakes": h,
                        "ports_sample": sorted(st["hshake"])[:32],
                        "window": self.window,
                    },
                }]
            return None, []
        return None, []
