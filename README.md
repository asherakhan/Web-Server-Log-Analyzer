# Web Server Log Analyzer

A lightweight, dependency-free **blue-team** tool that scans Apache/Nginx
access logs (Common or Combined Log Format) for signs of web attacks and
reconnaissance, then summarises the most suspicious source IPs.

It is purely defensive: it only **reads log files and reports findings**. No
requests, attacks, or network activity are performed. The detection signatures
are the same kind of rules a WAF or IDS applies.

---

## Why this project

Web servers are constantly probed, and their access logs are one of the richest
sources of attack evidence — but nobody reads thousands of log lines by hand.
This tool automates that triage: it applies attack signatures to every request,
correlates behaviour per source IP, and surfaces the handful of IPs worth
investigating. It maps directly to the **OWASP Top 10** (injection, XSS, broken
access control) that web-facing security roles care about.

## What it detects

| Category | Examples caught |
|----------|-----------------|
| **SQL Injection** | `UNION SELECT`, `' OR '1'='1`, `information_schema`, `SLEEP()` |
| **Path Traversal / LFI** | `../../etc/passwd`, `....//boot.ini`, `php://` |
| **Cross-Site Scripting** | `<script>`, `onerror=`, `javascript:` |
| **Sensitive Path Probing** | `/.env`, `/.git`, `/wp-login`, `/admin`, `/phpmyadmin` |
| **Scanner / attack tools** | sqlmap, Nikto, Nuclei, gobuster, wpscan, masscan, ... (by user-agent) |
| **Directory enumeration** | One IP generating many `404`s (brute-forcing paths) |

## Features

- Parses standard Apache/Nginx Common & Combined Log Format
- URL-decodes requests so encoded payloads (`%2e%2e`, `%20`) are still caught
- Per-IP correlation with a **Top Suspicious Source IPs** summary
- Configurable 404-sweep threshold
- Optional **JSON export** for SIEM / pipeline integration
- Non-zero exit code when findings exist (usable in cron / CI)
- Standard library only — no `pip install` required

## Usage

```bash
# Scan the included sample log
python3 weblog_analyzer.py sample_access.log

# Scan a real server log
python3 weblog_analyzer.py /var/log/nginx/access.log

# Make enumeration detection more sensitive (flag 8+ 404s from one IP)
python3 weblog_analyzer.py sample_access.log --enum-threshold 8

# Export findings to JSON
python3 weblog_analyzer.py sample_access.log --json findings.json
```

## Sample output

```
================================================================
 WEB SERVER LOG ANALYSIS REPORT
================================================================
 Requests parsed   : 28
 404-sweep threshold: 15 per IP
================================================================

[!] SQL Injection — 2 request(s):
    203.0.113.50    200  /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users
    203.0.113.50    200  /products?id=1'%20OR%20'1'='1

[!] Path Traversal / LFI — 2 request(s):
    198.51.100.7    404  /download?file=../../../../etc/passwd
    198.51.100.7    404  /view?page=....//....//....//boot.ini

[!] Cross-Site Scripting (XSS) — 2 request(s):
    192.0.2.88      200  /search?q=<script>alert(document.cookie)</script>
    192.0.2.88      200  /profile?name=<img%20src=x%20onerror=alert(1)>

[!] Scanner / attack-tool user-agents — 3 IP(s):
    203.0.113.50    sqlmap
    45.33.12.9      nuclei
    185.220.101.4   nikto

[!] Directory enumeration (high 404 count) — 1 IP(s):
    185.220.101.4   15 not-found responses

================================================================
 TOP SUSPICIOUS SOURCE IPs
================================================================
    45.33.12.9      4 category hit(s)
    185.220.101.4   4 category hit(s)
    203.0.113.50    3 category hit(s)
================================================================
```

## How it works

1. **Parsing** — each line is matched against a Combined Log Format regex to
   extract the IP, request path, status code, and user-agent.
2. **Signature scan** — the URL-decoded request path is tested against grouped
   regex signatures (SQLi, traversal, XSS, sensitive paths).
3. **User-agent scan** — user-agents are matched against a list of known
   scanner / attack tools.
4. **Behavioural scan** — `404` responses are counted per IP to catch directory
   enumeration that no single request would reveal.
5. **Correlation** — every flagged IP is tallied across categories and the
   worst offenders are ranked in a summary.

## Possible extensions

- GeoIP / ASN enrichment of flagged IPs
- Rate-based detection (requests per second) for DoS / scraping
- Output in a SIEM-friendly format (ECS / CEF JSON)
- Auto-generate firewall or `fail2ban` block rules from findings

## License

MIT — see [LICENSE](LICENSE).

---

*Built as a hands-on security project. `sample_access.log` is synthetic; all
IPs use documentation/reserved ranges (RFC 5737 / RFC 1918).*
