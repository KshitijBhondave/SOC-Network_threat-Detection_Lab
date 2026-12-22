import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  time TEXT,
  ts_iso TEXT,
  category TEXT,
  severity TEXT,
  priority TEXT,
  risk INTEGER,
  score REAL,
  src_ip TEXT,
  dst_ip TEXT,
  mitre_id TEXT,
  mitre_technique TEXT,
  mitre_tactic TEXT,
  evidence TEXT,
  detail TEXT
);
CREATE TABLE IF NOT EXISTS dns_queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  time TEXT,
  src_ip TEXT,
  qname TEXT,
  qtype TEXT,
  entropy REAL,
  name_len INTEGER
);
CREATE TABLE IF NOT EXISTS port_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  time TEXT,
  src_ip TEXT,
  dst_port INTEGER,
  flags TEXT
);
CREATE TABLE IF NOT EXISTS packets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  time TEXT,
  kind TEXT,
  src_ip TEXT,
  dst_ip TEXT,
  dst_port INTEGER
);
CREATE TABLE IF NOT EXISTS suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  time TEXT,
  ts_iso TEXT,
  category TEXT,
  src_ip TEXT,
  dst_ip TEXT,
  score REAL,
  reason TEXT,
  detail TEXT
);
"""

MIGRATION_COLUMNS = {
    "ts_iso": "TEXT",
    "priority": "TEXT",
    "risk": "INTEGER",
    "mitre_id": "TEXT",
    "mitre_technique": "TEXT",
    "mitre_tactic": "TEXT",
    "evidence": "TEXT",
}


class DB:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self._migrate()
        self.conn.commit()

    def _migrate(self):
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for name, ctype in MIGRATION_COLUMNS.items():
            if name not in cols:
                self.conn.execute("ALTER TABLE alerts ADD COLUMN %s %s" % (name, ctype))

    @staticmethod
    def _fmt(t):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))

    def insert_alert(self, a):
        self.conn.execute(
            "INSERT INTO alerts (ts, time, ts_iso, category, severity, priority, risk, score, "
            "src_ip, dst_ip, mitre_id, mitre_technique, mitre_tactic, evidence, detail) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a["ts"], self._fmt(a["ts"]), a.get("ts_iso"), a["category"], a["severity"],
             a.get("priority"), a.get("risk"), a["score"], a["src_ip"], a["dst_ip"],
             a.get("mitre_id"), a.get("mitre_technique"), a.get("mitre_tactic"),
             json.dumps(a.get("evidence", {})), a["detail"]))

    def insert_suppression(self, s):
        self.conn.execute(
            "INSERT INTO suppressions (ts, time, ts_iso, category, src_ip, dst_ip, score, reason, detail) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (s["ts"], self._fmt(s["ts"]), s.get("ts_iso"), s["category"], s["src_ip"],
             s["dst_ip"], s["score"], s["reason"], s["detail"]))

    def insert_dns(self, o):
        self.conn.execute(
            "INSERT INTO dns_queries (ts, time, src_ip, qname, qtype, entropy, name_len) VALUES (?,?,?,?,?,?,?)",
            (o["ts"], self._fmt(o["ts"]), o["src"], o["qname"], o["qtype"], o["entropy"], o["name_len"]))

    def insert_port(self, o):
        self.conn.execute(
            "INSERT INTO port_activity (ts, time, src_ip, dst_port, flags) VALUES (?,?,?,?,?)",
            (o["ts"], self._fmt(o["ts"]), o["src"], o["dst_port"], o["flags"]))

    def insert_packet(self, ev):
        self.conn.execute(
            "INSERT INTO packets (ts, time, kind, src_ip, dst_ip, dst_port) VALUES (?,?,?,?,?,?)",
            (ev["ts"], self._fmt(ev["ts"]), ev["kind"], ev.get("src"), ev.get("dst"), ev.get("dport")))

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.commit()
        self.conn.close()

    def all_alerts(self):
        return self.conn.execute("SELECT * FROM alerts ORDER BY ts ASC").fetchall()

    def dns_all(self):
        return self.conn.execute(
            "SELECT ts, src_ip, qname, qtype, entropy, name_len FROM dns_queries ORDER BY ts ASC").fetchall()

    def dns_near(self, src, ts, radius=60.0, limit=25):
        return self.conn.execute(
            "SELECT time, ts, src_ip, qname, qtype, entropy, name_len FROM dns_queries "
            "WHERE src_ip=? AND ts BETWEEN ? AND ? ORDER BY entropy DESC LIMIT ?",
            (src, ts - radius, ts + radius, limit)).fetchall()

    def port_near(self, src, ts, radius=60.0, limit=100):
        return self.conn.execute(
            "SELECT time, ts, src_ip, dst_port, flags FROM port_activity "
            "WHERE src_ip=? AND ts BETWEEN ? AND ? ORDER BY ts ASC LIMIT ?",
            (src, ts - radius, ts + radius, limit)).fetchall()

    def suppressions(self):
        return self.conn.execute(
            "SELECT time, ts_iso, category, src_ip, dst_ip, score, reason, detail "
            "FROM suppressions ORDER BY id DESC LIMIT 200").fetchall()

    def stats(self):
        return {
            "packets": self.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0],
            "alerts": self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "dns_queries": self.conn.execute("SELECT COUNT(*) FROM dns_queries").fetchone()[0],
            "port_activity": self.conn.execute("SELECT COUNT(*) FROM port_activity").fetchone()[0],
            "suppressed": self.conn.execute("SELECT COUNT(*) FROM suppressions").fetchone()[0],
            "severities": self.conn.execute(
                "SELECT severity, COUNT(*) FROM alerts GROUP BY severity ORDER BY 2 DESC").fetchall(),
            "priorities": self.conn.execute(
                "SELECT COALESCE(priority, 'unrated'), COUNT(*) FROM alerts "
                "GROUP BY COALESCE(priority, 'unrated') ORDER BY 2 DESC").fetchall(),
            "mitre_coverage": self.conn.execute(
                "SELECT COALESCE(mitre_id, 'unmapped'), COALESCE(mitre_technique, 'unmapped'), "
                "COALESCE(mitre_tactic, 'unmapped'), COUNT(*) FROM alerts "
                "GROUP BY mitre_id, mitre_technique, mitre_tactic ORDER BY 4 DESC").fetchall(),
            "top_alert_sources": self.conn.execute(
                "SELECT src_ip, category, COUNT(*), ROUND(AVG(score), 2) FROM alerts "
                "GROUP BY src_ip, category ORDER BY 3 DESC LIMIT 10").fetchall(),
            "alerts_table": self.conn.execute(
                "SELECT time, ts_iso, category, severity, priority, risk, score, src_ip, dst_ip, "
                "mitre_id, detail FROM alerts ORDER BY id DESC LIMIT 200").fetchall(),
            "top_sources": self.conn.execute(
                "SELECT src_ip, COUNT(*) FROM packets GROUP BY src_ip ORDER BY 2 DESC LIMIT 10").fetchall(),
            "packet_kinds": self.conn.execute(
                "SELECT kind, COUNT(*) FROM packets GROUP BY kind ORDER BY 2 DESC").fetchall(),
            "top_dns": self.conn.execute(
                "SELECT time, src_ip, qname, qtype, entropy FROM dns_queries ORDER BY entropy DESC LIMIT 25").fetchall(),
            "port_activity_table": self.conn.execute(
                "SELECT time, src_ip, dst_port, flags FROM port_activity ORDER BY id DESC LIMIT 100").fetchall(),
            "suppressions_table": self.conn.execute(
                "SELECT time, category, src_ip, score, reason, detail FROM suppressions ORDER BY id DESC LIMIT 100").fetchall(),
        }
