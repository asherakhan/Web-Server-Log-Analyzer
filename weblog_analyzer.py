#!/usr/bin/env python3
"""
Web Server Log Analyzer
=======================
A defensive (blue-team) tool that scans Apache/Nginx access logs (Common or
Combined Log Format) for signs of web attacks and reconnaissance:

  * SQL injection attempts
  * Path traversal / local file inclusion
  * Cross-site scripting (XSS)
  * Sensitive-path probing (/.env, /.git, /wp-login, /admin, ...)
  * Known scanner / attack-tool user-agents (sqlmap, nikto, nmap, ...)
  * Directory enumeration (one IP generating many 404s)

The tool only reads log files and reports findings. It performs no requests,
attacks, or network activity. Detection signatures are defensive — equivalent
to the rules a WAF or IDS would apply.

Author: Asher Khan
License: MIT
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import unquote

# Combined/Common Log Format:
# IP - - [time] "METHOD /path PROTO" status size "referer" "user-agent"
LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

# Attack signatures applied to the (URL-decoded) request path.
SIGNATURES = {
    "SQL Injection": [
        r"union\s+select", r"\bor\b\s+\d+\s*=\s*\d+", r"'\s*or\s*'",
        r"information_schema", r"sleep\s*\(", r"benchmark\s*\(",
        r"concat\s*\(", r"xp_cmdshell", r"--\s", r";--",
    ],
    "Path Traversal / LFI": [
        r"\.\./", r"\.\.\\", r"/etc/passwd", r"/proc/self",
        r"boot\.ini", r"\.\.%2f", r"\.\.%5c", r"php://",
    ],
    "Cross-Site Scripting (XSS)": [
        r"<script", r"onerror\s*=", r"onload\s*=",
        r"javascript:", r"alert\s*\(", r"<img[^>]+src",
    ],
    "Sensitive Path Probe": [
        r"/\.env", r"/\.git", r"/\.ssh", r"/wp-login", r"/wp-admin",
        r"/phpmyadmin", r"/administrator", r"/\.aws", r"/config\.php",
        r"/backup", r"/admin",
    ],
}
COMPILED = {cat: [re.compile(p, re.IGNORECASE) for p in pats]
            for cat, pats in SIGNATURES.items()}

SCANNER_UA = re.compile(
    r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|hydra|wpscan|"
    r"acunetix|nessus|fimap|w3af|zgrab|nuclei|feroxbuster",
    re.IGNORECASE)


def parse_log(path):
    events, bad = [], 0
    try:
        with open(path, "r", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                m = LOG_RE.match(line)
                if not m:
                    bad += 1
                    continue
                d = m.groupdict()
                d["status"] = int(d["status"])
                d["decoded"] = unquote(d["path"])
                events.append(d)
    except FileNotFoundError:
        sys.exit(f"[!] Log file not found: {path}")
    return events, bad


def scan_signatures(events):
    """Return findings[category] = list of (ip, path, status)."""
    findings = defaultdict(list)
    for ev in events:
        target = ev["decoded"]
        for cat, regexes in COMPILED.items():
            if any(r.search(target) for r in regexes):
                findings[cat].append((ev["ip"], ev["path"], ev["status"]))
                break  # one category per request is enough
    return findings


def scan_scanners(events):
    hits = defaultdict(set)  # ip -> set of tool names seen
    for ev in events:
        ua = ev.get("ua") or ""
        m = SCANNER_UA.search(ua)
        if m:
            hits[ev["ip"]].add(m.group(0).lower())
    return hits


def scan_enumeration(events, threshold):
    counts = Counter(ev["ip"] for ev in events if ev["status"] == 404)
    return {ip: n for ip, n in counts.items() if n >= threshold}


def print_report(events, bad, sigs, scanners, enum, threshold):
    line = "=" * 64
    print(line)
    print(" WEB SERVER LOG ANALYSIS REPORT")
    print(line)
    print(f" Requests parsed   : {len(events)}")
    if bad:
        print(f" Unparsed lines    : {bad}")
    print(f" 404-sweep threshold: {threshold} per IP")
    print(line)

    flagged_ips = Counter()

    for cat, hits in sigs.items():
        print(f"\n[!] {cat} — {len(hits)} request(s):")
        for ip, path, status in hits[:10]:
            flagged_ips[ip] += 1
            shown = path if len(path) <= 70 else path[:67] + "..."
            print(f"    {ip:<15} {status}  {shown}")
        if len(hits) > 10:
            print(f"    ... and {len(hits) - 10} more")

    if scanners:
        print(f"\n[!] Scanner / attack-tool user-agents — {len(scanners)} IP(s):")
        for ip, tools in scanners.items():
            flagged_ips[ip] += 1
            print(f"    {ip:<15} {', '.join(sorted(tools))}")

    if enum:
        print(f"\n[!] Directory enumeration (high 404 count) — {len(enum)} IP(s):")
        for ip, n in sorted(enum.items(), key=lambda kv: kv[1], reverse=True):
            flagged_ips[ip] += 1
            print(f"    {ip:<15} {n} not-found responses")

    print("\n" + line)
    if flagged_ips:
        print(" TOP SUSPICIOUS SOURCE IPs")
        print(line)
        for ip, n in flagged_ips.most_common(10):
            print(f"    {ip:<15} {n} category hit(s)")
    else:
        print(" [OK] No suspicious activity detected.")
    print(line + "\n")


def main():
    ap = argparse.ArgumentParser(
        description="Scan Apache/Nginx access logs for web attacks.")
    ap.add_argument("logfile", help="Path to the access log")
    ap.add_argument("-e", "--enum-threshold", type=int, default=15,
                    help="404s from one IP to flag enumeration (default: 15)")
    ap.add_argument("-j", "--json", metavar="FILE",
                    help="Also write findings to a JSON file")
    args = ap.parse_args()

    events, bad = parse_log(args.logfile)
    sigs = scan_signatures(events)
    scanners = scan_scanners(events)
    enum = scan_enumeration(events, args.enum_threshold)

    print_report(events, bad, sigs, scanners, enum, args.enum_threshold)

    if args.json:
        out = {
            "signatures": {c: [{"ip": i, "path": p, "status": s}
                               for i, p, s in h] for c, h in sigs.items()},
            "scanner_user_agents": {ip: sorted(t) for ip, t in scanners.items()},
            "directory_enumeration": enum,
        }
        with open(args.json, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"[i] Findings written to {args.json}")

    sys.exit(1 if (sigs or scanners or enum) else 0)


if __name__ == "__main__":
    main()
