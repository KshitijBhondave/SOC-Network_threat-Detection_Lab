#!/usr/bin/env python3
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class HECHandler(BaseHTTPRequestHandler):
    token = None
    out_path = None
    verbose = False
    received = 0

    def _reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path.rstrip("/") != "/services/collector/event":
            self._reply(404, {"text": "Invalid endpoint", "code": 5})
            return
        if self.token and self.headers.get("Authorization", "") != "Splunk " + self.token:
            self._reply(401, {"text": "Invalid token", "code": 3})
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            doc = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:
            self._reply(400, {"text": "Invalid JSON: %s" % exc, "code": 6})
            return
        event = doc.get("event", doc)
        HECHandler.received += 1
        if self.verbose:
            print(json.dumps(doc, indent=2), flush=True)
        else:
            print("[HEC] #%d index=%s sourcetype=%s src=%s category=%s severity=%s priority=%s mitre=%s" % (
                HECHandler.received, doc.get("index", "-"), doc.get("sourcetype", "-"),
                event.get("src_ip", "-"), event.get("category", "-"),
                event.get("severity", "-"), event.get("priority", "-"),
                event.get("mitre_id", "-")), flush=True)
        if self.out_path:
            with open(self.out_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(doc, default=str) + "\n")
        self._reply(200, {"text": "Success", "code": 0})

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser(description="Mock Splunk HEC endpoint for offline demos")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--token", default="demo-token")
    ap.add_argument("--out", help="append received HEC payloads to this JSONL file")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    HECHandler.token = args.token
    HECHandler.out_path = args.out
    HECHandler.verbose = args.verbose
    server = ThreadingHTTPServer((args.host, args.port), HECHandler)
    print("[*] mock Splunk HEC listening on http://%s:%d/services/collector/event (token=%s)" % (
        args.host, args.port, args.token), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopping mock HEC (%d events received)" % HECHandler.received)
        server.server_close()


if __name__ == "__main__":
    main()
