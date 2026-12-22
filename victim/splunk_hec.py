import json
import ssl
import urllib.request

HEC_PATH = "/services/collector/event"


class SplunkHEC:
    def __init__(self, url, token=None, index=None, sourcetype="dns_ids:alert",
                 source="dns-tunnel-ids", verify_tls=True, dry_run=None, timeout=3.0):
        self.url = self._endpoint(url)
        self.token = token or ""
        self.index = index
        self.sourcetype = sourcetype
        self.source = source
        self.verify_tls = verify_tls
        self.dry_run = dry_run
        self.timeout = timeout

    @staticmethod
    def _endpoint(url):
        if not url:
            return ""
        url = url.rstrip("/")
        if url.endswith(HEC_PATH):
            return url
        return url + HEC_PATH

    def envelope(self, event):
        doc = {
            "time": event.get("ts"),
            "host": event.get("src_ip") or "ids",
            "source": self.source,
            "sourcetype": self.sourcetype,
            "event": event,
        }
        if self.index:
            doc["index"] = self.index
        return doc

    def send(self, event):
        doc = self.envelope(event)
        if self.dry_run:
            with open(self.dry_run, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(doc, default=str) + "\n")
            return True, "dry-run"
        if not self.url:
            return False, "no HEC url configured"
        context = None
        if self.url.startswith("https") and not self.verify_tls:
            context = ssl._create_unverified_context()
        req = urllib.request.Request(
            self.url,
            data=json.dumps(doc, default=str).encode(),
            headers={
                "Authorization": "Splunk " + self.token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=context) as resp:
                body = resp.read().decode("utf-8", "replace")
                return 200 <= resp.status < 300, body
        except Exception as exc:
            return False, str(exc)
