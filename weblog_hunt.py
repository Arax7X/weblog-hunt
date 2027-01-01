#!/usr/bin/env python3
"""Find attack attempts in web server access logs, and show which ones got an answer."""
import argparse
import gzip
import ipaddress
import json
import os
import re
import sys
import zlib
from collections import defaultdict
from urllib.parse import unquote_plus

__version__ = "0.1.0"
LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>(?:[^"\\]|\\.)*?)'
                  r'(?: HTTP/[\d.]+)?" (?P<status>\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "(?P<agent>(?:[^"\\]|\\.)*)")?')
URL_RULES = [
    ("sql-injection", re.compile(r"(?i)union[\s/*]+(all[\s/*]+)?select|'\s*or\s+'?\d+'?\s*=\s*'?\d|sleep\(\d+\)|information_schema|;\s*drop\s+table")),
    ("path-traversal", re.compile(r"(\.\./|\.\.\\){2,}|/etc/passwd|[a-zA-Z]:\\windows\\")),
    ("script-injection", re.compile(r"(?i)<script\b|javascript:|\bon(error|load)\s*=")),
    ("command-injection", re.compile(r"(?i)[;|`]\s*(cat|wget|curl|id|uname|bash|sh)\b|\$\((cat|id|wget|curl)\b")),
    ("secret-probe", re.compile(r"(?i)/\.(env|git|aws|ssh)(/|$|\?|\.)|/(wp-config\.php|id_rsa|\.htpasswd)")),
    ("cloud-metadata", re.compile(r"(?i)169\.254\.169\.254|metadata\.google\.internal")),
    ("log4shell", re.compile(r"(?i)\$\{(jndi|\$\{)")),
]
SCANNERS = re.compile(r"(?i)\b(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan)\b")
LOGIN = re.compile(r"(?i)/(login|signin|wp-login\.php|auth|session)\b")


def is_address(text):
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def decode(url):
    # Attackers often encode twice to slip past filters.
    return unquote_plus(unquote_plus(url))


def scan(lines, threshold=10, ignore=()):
    """Return findings grouped by source address and kind, plus the count of unreadable lines."""
    groups = {}
    failures = defaultdict(int)
    skipped = 0

    def add(ip, kind, url, status):
        g = groups.setdefault((ip, kind), {"ip": ip, "kind": kind, "count": 0, "answered": 0, "example": url[:200]})
        g["count"] += 1
        if 200 <= status < 300:
            if not g["answered"]:
                g["example"] = url[:200]
            g["answered"] += 1

    for line in lines:
        match = LINE.match(line)
        if not match:
            skipped += bool(line.strip())
            continue
        ip, url, status = match["ip"], match["url"], int(match["status"])
        agent = match["agent"] or ""
        if any(ipaddress.ip_address(ip) in net for net in ignore if is_address(ip)):
            continue
        text = decode(url)
        for kind, pattern in URL_RULES:
            if pattern.search(text) or (kind == "log4shell" and pattern.search(agent)):
                add(ip, kind, url, status)
        if SCANNERS.search(agent):
            add(ip, "scanner", url, status)
        if status in (401, 403) or (match["method"] == "POST" and LOGIN.search(url) and status == 200):
            if LOGIN.search(url) or status == 401:
                failures[ip] += 1
                if failures[ip] >= threshold:
                    g = groups.setdefault((ip, "password-guessing"), {"ip": ip, "kind": "password-guessing",
                                                                      "count": 0, "answered": 0, "example": url[:200]})
                    g["count"] = failures[ip]
        # A redirect after that many failures usually means one of the guesses worked.
        elif (match["method"] == "POST" and status in (302, 303) and failures.get(ip, 0) >= threshold
              and LOGIN.search(url)):
            groups[(ip, "password-guessing")]["answered"] += 1
    found = sorted(groups.values(), key=lambda g: (-g["answered"], -g["count"], g["ip"], g["kind"]))
    return found, skipped


def open_log(name):
    if name == "-":
        return sys.stdin
    opener = gzip.open if name.endswith(".gz") else open
    return opener(name, "rt", encoding="utf-8", errors="replace")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="weblog-hunt", description=__doc__)
    parser.add_argument("logs", nargs="+", help="access log files, .gz allowed, or - for stdin")
    parser.add_argument("--threshold", type=int, default=10, help="failed logins before reporting (default 10)")
    parser.add_argument("--ignore", action="append", default=[], type=ipaddress.ip_network,
                        help="address or network to leave out, such as your own scanner (repeatable)")
    parser.add_argument("--answered-only", action="store_true",
                        help="only what got through, for a scheduled job that should stay quiet otherwise")
    parser.add_argument("--addresses", action="store_true",
                        help="print only the source addresses, one per line, for a block list")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    def lines():
        for name in args.logs:
            handle = open_log(name)
            try:
                yield from handle
            finally:
                if handle is not sys.stdin:
                    handle.close()

    try:
        found, skipped = scan(lines(), args.threshold, args.ignore)
    except (OSError, EOFError, zlib.error) as error:
        print(f"weblog-hunt: {error}", file=sys.stderr)
        return 2
    if args.answered_only:
        found = [g for g in found if g["answered"]]
    if skipped:
        print(f"weblog-hunt: {skipped} line(s) were not in the common or combined format", file=sys.stderr)
    if args.addresses:
        # Only real addresses: a log can hold names that a firewall must not be fed.
        for ip in dict.fromkeys(g["ip"] for g in found if is_address(g["ip"])):
            print(ip)
    elif args.json:
        print(json.dumps(found, indent=2))
    else:
        for g in found:
            mark = f"{g['answered']} ANSWERED" if g["answered"] else "all refused"
            # Log text is written by strangers: strip control characters before showing it.
            example = "".join(c if c.isprintable() else "?" for c in g["example"])
            print(f"{g['ip']:<15} {g['kind']:<18} {g['count']:>5}x  {mark}  {example}")
        print(f"{len(found)} finding(s)")
    return 1 if found else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
