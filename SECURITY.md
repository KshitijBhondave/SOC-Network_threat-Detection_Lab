# Security Policy

## Project scope

`dns-tunnel-ids` is an educational, self-contained security lab. It includes
offensive-style test tools (a TCP port scanner and a DNS tunneling client) and a
defensive IDS. The tools are deliberately simple and are not intended for
production use or for testing systems without authorisation.

Use them only on machines and networks you own or have explicit written
permission to test. You are responsible for complying with applicable laws and
organisational policies.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | Yes |
| 1.0.x | Best effort |

## Reporting a vulnerability

If you find a security issue in this project:

1. Do not open a public issue with exploit details.
2. Contact the maintainer privately (for example via the email listed on the
   GitHub profile of the repository owner) with:
   - affected version/commit,
   - steps to reproduce,
   - potential impact,
   - suggested fix if known.
3. Allow reasonable time for triage and a fix before publishing details.

## Handling secrets and lab data

- Never commit real credentials, Splunk HEC tokens, webhook URLs or captured
  production traffic to the repository.
- `.gitignore` excludes databases, pcaps and JSONL logs, but verify your
  working tree before pushing.
- `--splunk-token` is passed on the command line for demo convenience; prefer
  environment variables or a secret manager in real environments.
- `--splunk-insecure` disables TLS certificate verification and is intended
  only for local lab instances with self-signed certificates.
- Captured pcaps, DNS query names and alert details may contain sensitive
  information. Treat the SQLite database and logs as confidential.

## Known limitations relevant to security

- The DNS tunnel/port scanner are lab proof-of-concepts with no authentication,
  encryption, rate limiting or stealth guarantees.
- The IDS uses statistical thresholds, not machine learning; it can produce
  false positives and false negatives as documented in
  [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md).
- Live capture parses IPv4/Ethernet only and does not reassemble TCP streams.
- Alert webhook delivery is best-effort and does not retry on failure.
- The optional Splunk HEC client is synchronous and sends one event at a time.
