# Termux Mobile Security Toolkit v7.0 (Unified)

A modular, scope-enforced Python security reconnaissance, traffic inspection, and vulnerability disclosure suite built for mobile security research and AppSec auditing.


## Sister tools

- **apiguard** - Static security scanner for Python APIs, IDOR auditor: https://github.com/hopedev199/apiguard
- **webguard** - Scan a live website for XSS, SQLi, IDOR, exposed .env: https://github.com/hopedev199/webguard

sec7 is the mobile Termux toolkit. APIGuard scans API code. Webguard scans the running website.

If sec7 helps you, please star the repo.

## Architecture & Core Capabilities

### 1. Scope-Guarded & Audit Suite (v7.0)
* **Scope Enforcement (`core/scope_guard.py`):** Hard allowlist (`data/scope.txt`) and rate-limiting wrapper that blocks out-of-scope requests before packets leave the device.
* **JS Endpoint & Secret Scraper:** Extracts hidden API routes (`/api/`, `/v1/`, `/admin`) and hardcoded credentials/tokens from in-scope JavaScript bundles.
* **CORS Misconfiguration Checker:** Probes arbitrary origins, `null` sandboxed iframe origins, prefix bypasses, and suffix bypasses alongside `Access-Control-Allow-Credentials`.
* **Subdomain Takeover Fingerprinter:** Detects dangling DNS/CNAME service signatures across 14 cloud and SaaS providers (AWS S3, GitHub Pages, Heroku, Azure, Fastly, Netlify, Vercel, etc.).
* **Tech-Stack & NVD CVE Matcher:** Fingerprints server/CMS banners and queries NIST's NVD CVE 2.0 API for matching vulnerabilities with offline fallback.
* **Workspace File Integrity Auditor:** SHA-256 baseline hashing (`data/baseline_hashes.json`) to detect unauthorized modifications to toolkit files.

### 2. Classic Recon, Traffic & Reporting Suite
* **HTTP Security Header & TLS Recon:** Performs strict X.509 certificate verification, unverified handshake metadata fallback, deprecated protocol probing (`TLS 1.0`/`1.1`), weak cipher checks (`RC4`, `3DES`, `NULL`), mixed-content scanning, and context-aware `HSTS`/`CSP` auditing.
* **Mini-Burp (HTTP Proxy & Request Repeater):** Intercepting proxy and manual HTTP request crafter for reproducing IDOR, XSS, SQLi, and header/cookie privilege escalation PoCs.
* **Smart Multithreaded Directory Scanner:** Soft-404 baseline detection to minimize false positives during path enumeration.
* **Automated Report & Disclosure Engine:** Deduplicates JSON scan logs, filters high-signal findings, generates Markdown reports with reproducible `curl` PoCs, and supports Human-in-the-Loop Gmail disclosure.
* **Additional Utilities:** Cryptographic password generator, DNS/VHost subdomain finder, TCP port/banner scanner, PCAP traffic analyzer, and APK static endpoint/secret extractor.

## Security Lab & Remediation
Tested end-to-end against an intentionally vulnerable local lab (`vuln_app.py` — verifying IDOR, Reflected XSS, SQLi, and Header Auth Bypass) and validated against a hardened HTTP server (`secure_server.py`) enforcing `CSP`, `X-Frame-Options: DENY`, `nosniff`, banner masking, and reduced attack surface.

## Disclaimer
Built strictly for authorized security research, educational labs, and responsible vulnerability disclosure programs (VDPs).

## Quick Start (Termux)
```bash
pkg install python git
git clone https://github.com/hopedev199/sec7.git
cd sec7
pip install -r requirements.txt
cp data/scope.example.txt data/scope.txt
# Edit data/scope.txt: add only domains you own or are authorized to test
python main.py
```

## Authorized Use
Use sec7 only on systems you own or have explicit written authorization to test.
