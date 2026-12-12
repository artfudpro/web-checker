#!/usr/bin/env python3
"""web-checker — website security posture checker.

For bug hunters and site owners checking targets they are authorized
to test. Fetches a URL and reports: status + redirect chain, response
time, server/tech hints, security headers present/missing with a
simple grade, cookie flags, TLS certificate details (https), and
whether /robots.txt and /sitemap.xml exist.

Standard library only. It makes a handful of plain GET requests —
no scanning, no fuzzing, no exploitation.

Examples:
    python3 web_checker.py check https://example.com
    python3 web_checker.py check https://example.com --json
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

USER_AGENT = "web-checker/1.0 (+authorized security posture check)"

RESPONSIBLE_USE = (
    "Only check sites you own or are authorized to test "
    "(e.g. an in-scope bug bounty program)."
)

# Security headers we grade, with a one-line explanation each.
SECURITY_HEADERS = {
    "strict-transport-security": "Forces HTTPS (HSTS); prevents downgrade attacks.",
    "content-security-policy": "Controls which resources may load; mitigates XSS.",
    "x-frame-options": "Prevents clickjacking via framing (or use CSP frame-ancestors).",
    "x-content-type-options": "Stops MIME sniffing (should be 'nosniff').",
    "referrer-policy": "Limits how much URL data leaks to other sites.",
    "permissions-policy": "Restricts powerful browser features (camera, mic, etc.).",
}


# --------------------------------------------------------------------------
# Pure grading logic (no network — unit-testable)
# --------------------------------------------------------------------------

def normalize_headers(headers: dict) -> dict:
    """Lowercase header names; keep the first value for duplicates."""
    normalized = {}
    for name, value in headers.items():
        normalized.setdefault(name.lower(), value)
    return normalized


def grade_headers(headers: dict) -> list[dict]:
    """Grade security headers. Returns a findings list.

    Each finding: {header, present, value, note}. X-Frame-Options
    counts as present when CSP carries frame-ancestors instead.
    """
    h = normalize_headers(headers)
    findings = []
    csp = h.get("content-security-policy", "")
    for header, explanation in SECURITY_HEADERS.items():
        value = h.get(header)
        present = value is not None
        note = explanation
        if header == "x-frame-options" and not present and "frame-ancestors" in csp:
            present = True
            value = "(via CSP frame-ancestors)"
            note = "Clickjacking protection provided by CSP frame-ancestors."
        if header == "x-content-type-options" and present \
                and value.strip().lower() != "nosniff":
            note = f"Present but should be 'nosniff' (got '{value}')."
        findings.append({
            "header": header,
            "present": present,
            "value": value,
            "note": note,
        })
    return findings


def header_grade(findings: list[dict]) -> str:
    """Simple letter grade from the fraction of headers present."""
    if not findings:
        return "F"
    present = sum(1 for f in findings if f["present"])
    ratio = present / len(findings)
    if ratio >= 1.0:
        return "A"
    if ratio >= 0.8:
        return "B"
    if ratio >= 0.6:
        return "C"
    if ratio >= 0.4:
        return "D"
    if ratio >= 0.2:
        return "E"
    return "F"


def parse_cookie_flags(set_cookie_values: list[str]) -> list[dict]:
    """Parse Set-Cookie headers into name + flag findings."""
    cookies = []
    for raw in set_cookie_values:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else ""
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True)
                 for p in parts[1:]}
        cookies.append({
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite") if isinstance(attrs.get("samesite"), str) else None,
        })
    return cookies


def tech_hints(headers: dict) -> dict:
    """Server / technology hints from response headers."""
    h = normalize_headers(headers)
    hints = {}
    if "server" in h:
        hints["server"] = h["server"]
    if "x-powered-by" in h:
        hints["x_powered_by"] = h["x-powered-by"]
    if "x-generator" in h:
        hints["x_generator"] = h["x-generator"]
    return hints


# --------------------------------------------------------------------------
# Network checks
# --------------------------------------------------------------------------

class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain: list[tuple[int, str]] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, timeout: float = 15) -> dict:
    """GET a URL, following redirects. Returns status/headers/timing."""
    recorder = _RedirectRecorder()
    opener = urllib.request.build_opener(recorder)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    start = time.monotonic()
    try:
        with opener.open(request, timeout=timeout) as resp:
            body = resp.read(65536)  # first 64 KB is plenty for headers/status
            status = resp.status
            final_url = resp.geturl()
            raw_headers = resp.headers
    except urllib.error.HTTPError as exc:
        body = exc.read(65536) if exc.fp else b""
        status = exc.code
        final_url = exc.geturl()
        raw_headers = exc.headers
    elapsed = time.monotonic() - start
    headers = {}
    set_cookies = []
    for name, value in raw_headers.items():
        if name.lower() == "set-cookie":
            set_cookies.append(value)
        headers.setdefault(name, value)
    return {
        "url": url,
        "final_url": final_url,
        "status": status,
        "redirect_chain": [{"status": code, "to": target}
                           for code, target in recorder.chain],
        "response_time_ms": round(elapsed * 1000),
        "headers": headers,
        "set_cookies": set_cookies,
        "body_bytes_read": len(body),
    }


def tls_info(hostname: str, port: int = 443, timeout: float = 10) -> dict:
    """TLS certificate + protocol details for an https host."""
    context = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
            protocol = tls.version()
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    subject = dict(x[0] for x in cert.get("subject", ()))
    not_after = cert.get("notAfter", "")
    expires = None
    days_left = None
    if not_after:
        expires_dt = datetime.strptime(
            not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        expires = expires_dt.date().isoformat()
        days_left = (expires_dt - datetime.now(timezone.utc)).days
    return {
        "protocol": protocol,
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "subject": subject.get("commonName"),
        "expires": expires,
        "days_left": days_left,
    }


def check_well_known(base_url: str, timeout: float = 10) -> dict:
    """Existence of /robots.txt and /sitemap.xml."""
    result = {}
    for name in ("robots.txt", "sitemap.xml"):
        target = urllib.parse.urljoin(base_url, "/" + name)
        request = urllib.request.Request(
            target, headers={"User-Agent": USER_AGENT}, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                result[name] = {"exists": resp.status == 200, "status": resp.status}
        except urllib.error.HTTPError as exc:
            result[name] = {"exists": False, "status": exc.code}
        except (urllib.error.URLError, OSError):
            result[name] = {"exists": False, "status": None}
    return result


def check(url: str, timeout: float = 15) -> dict:
    """Full posture check. Returns a JSON-serializable report dict."""
    if "://" not in url:
        url = "https://" + url
    fetched = fetch(url, timeout=timeout)
    findings = grade_headers(fetched["headers"])
    report = {
        "url": fetched["url"],
        "final_url": fetched["final_url"],
        "status": fetched["status"],
        "redirect_chain": fetched["redirect_chain"],
        "response_time_ms": fetched["response_time_ms"],
        "tech_hints": tech_hints(fetched["headers"]),
        "security_headers": findings,
        "grade": header_grade(findings),
        "cookies": parse_cookie_flags(fetched["set_cookies"]),
        "tls": None,
        "well_known": check_well_known(fetched["final_url"], timeout=timeout),
        "responsible_use": RESPONSIBLE_USE,
    }
    parsed = urllib.parse.urlparse(fetched["final_url"])
    if parsed.scheme == "https" and parsed.hostname:
        try:
            report["tls"] = tls_info(parsed.hostname, parsed.port or 443,
                                     timeout=timeout)
        except (OSError, ssl.SSLError) as exc:
            report["tls"] = {"error": str(exc)}
    return report


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def print_report(report: dict) -> None:
    print(f"URL:            {report['url']}")
    if report["final_url"] != report["url"]:
        print(f"Final URL:      {report['final_url']}")
    for hop in report["redirect_chain"]:
        print(f"  redirect {hop['status']} -> {hop['to']}")
    print(f"Status:         {report['status']}")
    print(f"Response time:  {report['response_time_ms']} ms")
    if report["tech_hints"]:
        hints = ", ".join(f"{k}={v}" for k, v in report["tech_hints"].items())
        print(f"Tech hints:     {hints}")
    print(f"\nSecurity headers (grade {report['grade']}):")
    for finding in report["security_headers"]:
        mark = "OK  " if finding["present"] else "MISS"
        value = f" = {finding['value']}" if finding["present"] and finding["value"] else ""
        print(f"  [{mark}] {finding['header']}{value}")
        if not finding["present"]:
            print(f"         {finding['note']}")
    if report["cookies"]:
        print("\nCookies:")
        for cookie in report["cookies"]:
            flags = []
            flags.append("Secure" if cookie["secure"] else "no-Secure")
            flags.append("HttpOnly" if cookie["httponly"] else "no-HttpOnly")
            flags.append(f"SameSite={cookie['samesite']}" if cookie["samesite"]
                         else "no-SameSite")
            print(f"  {cookie['name']}: {', '.join(flags)}")
    if report["tls"]:
        tls = report["tls"]
        print("\nTLS:")
        if "error" in tls:
            print(f"  error: {tls['error']}")
        else:
            print(f"  Protocol: {tls['protocol']}")
            print(f"  Issuer:   {tls['issuer']}")
            print(f"  Expires:  {tls['expires']} ({tls['days_left']} days left)")
    print("\nWell-known files:")
    for name, info in report["well_known"].items():
        state = "exists" if info["exists"] else "not found"
        print(f"  /{name}: {state} (HTTP {info['status']})")
    print(f"\n{report['responsible_use']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-checker",
        description="Website security posture checker (authorized targets only).")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check", help="check a URL's security posture")
    p.add_argument("url")
    p.add_argument("--json", action="store_true", help="output JSON")
    p.add_argument("--timeout", type=float, default=15)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check":
        try:
            report = check(args.url, timeout=args.timeout)
        except (urllib.error.URLError, OSError) as exc:
            print(f"Error: could not fetch {args.url}: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print_report(report)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
