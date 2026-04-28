#!/usr/bin/env python3
"""
Web Vulnerability Scanner
Scans web forms for XSS and SQL Injection vulnerabilities
Author: Abylay Tursun
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import sys
import time

# ── Payloads ──────────────────────────────────────────────────────────────────

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    '"><script>alert(1)</script>',
    "<img src=x onerror=alert(1)>",
    "';alert('XSS');//",
]

SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "\" OR \"1\"=\"1",
    "1; DROP TABLE users--",
]

SQLI_ERRORS = [
    "sql syntax",
    "mysql_fetch",
    "unclosed quotation",
    "pg_query",
    "sqlite_query",
    "ora-01756",
    "syntax error",
    "warning: mysql",
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def get_forms(url, session):
    """Extract all forms from a page."""
    try:
        resp = session.get(url, timeout=10)
        soup = BeautifulSoup(resp.content, "html.parser")
        return soup.find_all("form")
    except requests.RequestException as e:
        print(f"  [!] Could not fetch {url}: {e}")
        return []


def form_details(form):
    """Return action, method, and input fields of a form."""
    details = {
        "action": form.attrs.get("action", "").lower(),
        "method": form.attrs.get("method", "get").lower(),
        "inputs": [],
    }
    for tag in form.find_all(["input", "textarea", "select"]):
        details["inputs"].append({
            "type":  tag.attrs.get("type", "text"),
            "name":  tag.attrs.get("name"),
            "value": tag.attrs.get("value", ""),
        })
    return details


def submit_form(form_info, url, payload, session):
    """Fill every text field with payload and submit."""
    target = urljoin(url, form_info["action"])
    data = {}
    for field in form_info["inputs"]:
        if field["type"] in ("text", "search", "email", "password", "textarea"):
            data[field["name"]] = payload
        elif field["name"]:
            data[field["name"]] = field["value"]
    try:
        if form_info["method"] == "post":
            return session.post(target, data=data, timeout=10)
        return session.get(target, params=data, timeout=10)
    except requests.RequestException:
        return None

# ── Scanners ──────────────────────────────────────────────────────────────────

def scan_xss(url, session):
    """Test each form for reflected XSS."""
    vulnerabilities = []
    forms = get_forms(url, session)
    print(f"  [*] Found {len(forms)} form(s) — testing XSS...")

    for form in forms:
        info = form_details(form)
        for payload in XSS_PAYLOADS:
            resp = submit_form(info, url, payload, session)
            if resp and payload in resp.text:
                vulnerabilities.append({
                    "type":    "XSS",
                    "url":     url,
                    "payload": payload,
                    "form":    info["action"] or "(same page)",
                })
                break  # one hit per form is enough
    return vulnerabilities


def scan_sqli(url, session):
    """Test each form for SQL Injection via error-based detection."""
    vulnerabilities = []
    forms = get_forms(url, session)
    print(f"  [*] Found {len(forms)} form(s) — testing SQLi...")

    for form in forms:
        info = form_details(form)
        for payload in SQLI_PAYLOADS:
            resp = submit_form(info, url, payload, session)
            if resp:
                body = resp.text.lower()
                if any(err in body for err in SQLI_ERRORS):
                    vulnerabilities.append({
                        "type":    "SQL Injection",
                        "url":     url,
                        "payload": payload,
                        "form":    info["action"] or "(same page)",
                    })
                    break
    return vulnerabilities

# ── Report ────────────────────────────────────────────────────────────────────

def print_report(results):
    print("\n" + "=" * 55)
    print("  SCAN REPORT")
    print("=" * 55)
    if not results:
        print("  [+] No vulnerabilities detected.")
    else:
        for i, vuln in enumerate(results, 1):
            print(f"\n  [{i}] {vuln['type']} FOUND")
            print(f"      URL    : {vuln['url']}")
            print(f"      Form   : {vuln['form']}")
            print(f"      Payload: {vuln['payload']}")
    print("\n" + "=" * 55)
    print(f"  Total issues: {len(results)}")
    print("=" * 55)

# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <url>")
        print("Example: python scanner.py http://testphp.vulnweb.com")
        sys.exit(1)

    target = sys.argv[1]
    if not target.startswith("http"):
        target = "http://" + target

    print(f"\n[~] Starting scan on: {target}")
    print("-" * 55)

    session = requests.Session()
    session.headers["User-Agent"] = "VulnScanner/1.0 (educational)"

    all_vulns = []

    print("\n[1/2] XSS Scan")
    all_vulns += scan_xss(target, session)
    time.sleep(0.5)

    print("\n[2/2] SQL Injection Scan")
    all_vulns += scan_sqli(target, session)

    print_report(all_vulns)


if __name__ == "__main__":
    main()
