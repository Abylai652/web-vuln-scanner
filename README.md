# Web Vulnerability Scanner 🔍

A Python-based tool for detecting **XSS** and **SQL Injection** vulnerabilities in web application forms.

> ⚠️ **Disclaimer:** For educational purposes only. Use only on systems you own or have explicit written permission to test.

## Features

- Crawls all `<form>` elements on a target page
- Tests for **Reflected XSS** using common payloads
- Tests for **SQL Injection** via error-based detection
- Clean terminal report with payload details
- Lightweight — no external frameworks required

## Tech Stack

`Python 3` · `requests` · `BeautifulSoup4`

## Installation

```bash
git clone https://github.com/abulai-tursun/web-vuln-scanner
cd web-vuln-scanner
pip install -r requirements.txt
```

## Usage

```bash
python scanner.py http://testphp.vulnweb.com
```

### Sample Output

```
[~] Starting scan on: http://testphp.vulnweb.com
-------------------------------------------------------

[1/2] XSS Scan
  [*] Found 3 form(s) — testing XSS...

[2/2] SQL Injection Scan
  [*] Found 3 form(s) — testing SQLi...

=======================================================
  SCAN REPORT
=======================================================

  [1] SQL Injection FOUND
      URL    : http://testphp.vulnweb.com
      Form   : /search.php
      Payload: '

  Total issues: 1
=======================================================
```

## Safe Test Targets

These are intentionally vulnerable sites for practice:

| Site | URL |
|------|-----|
| DVWA | http://dvwa.co.uk |
| WebGoat | https://webgoat.org |
| VulnWeb | http://testphp.vulnweb.com |
| HackTheBox (Web) | https://hackthebox.com |

## How It Works

1. Fetches the target URL and parses all HTML forms
2. Fills text fields with attack payloads
3. Submits the form and analyzes the response
4. Detects XSS via reflection check, SQLi via error string matching

## OWASP References

- [A03:2021 – Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [A03:2021 – XSS](https://owasp.org/www-community/attacks/xss/)

## Author

**Abylay Tursun** — Cybersecurity student @ KazNU  
[github.com/abulai-tursun](https://github.com/abulai-tursun)
