from hash_suite import run_hash_suite
from urllib.parse import quote, urlsplit, urlunsplit
from apk_extractor import run_apk_module
import json
import os
import secrets
import socket
import string
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import requests
import urllib3
from report_engine import run_reporting_engine

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "Mozilla/5.0 (Security-Research-Toolkit/4.0)"
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

SESSION = requests.Session()
_retry = Retry(total=3, backoff_factor=0.5, status_forcelist=[502, 503, 504], allowed_methods=["GET", "HEAD", "OPTIONS"])
SESSION.mount("https://", HTTPAdapter(max_retries=_retry))
SESSION.mount("http://", HTTPAdapter(max_retries=_retry))
SESSION.headers.update({"User-Agent": USER_AGENT})


def clean_host(raw_input_str):
    cleaned = raw_input_str.strip().replace("https://", "").replace("http://", "")
    host, _, _ = cleaned.partition("/")
    return host.split(":")[0]


def save_report(target, section, lines):
    date_str = datetime.now().strftime("%Y%m%d")
    txt_file = f"report_{date_str}.txt"
    json_file = f"report_{date_str}.json"
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(txt_file, "a", encoding="utf-8") as f:
        f.write("\n========================================\n")
        f.write(f"TARGET: {target} | MODULE: {section}\n")
        f.write(f"TIME: {timestamp}\n")
        f.write("========================================\n")
        for line in lines:
            f.write(line + "\n")

    entry = {
        "timestamp": timestamp,
        "target": target,
        "module": section,
        "findings": lines,
    }
    existing = []
    if os.path.exists(json_file):
        try:
            with open(json_file, "r", encoding="utf-8") as jf:
                existing = json.load(jf)
        except (json.JSONDecodeError, OSError):
            existing = []
    existing.append(entry)
    with open(json_file, "w", encoding="utf-8") as jf:
        json.dump(existing, jf, indent=2)

    print(f"\n[+] Saved report to {txt_file} & {json_file}")


def load_wordlist(default_items):
    path = input("Enter wordlist path (or press Enter for built-in list): ").strip()
    if path:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
            print(f"[*] Loaded {len(words)} entries from {path}")
            return words
        print(f"[-] File not found: {path}. Falling back to built-in list.")
    return default_items


def set_user_agent():
    global USER_AGENT
    handle = input("\nEnter your HackerOne/BugBounty handle (or press Enter for default): ").strip()
    if handle:
        USER_AGENT = f"Mozilla/5.0 (BugBounty-Researcher-{handle})"
        SESSION.headers.update({"User-Agent": USER_AGENT})
        print(f"[+] User-Agent updated to: {USER_AGENT}")


def pass_gen():
    print("\n--- CRYPTOGRAPHIC PASSWORD GENERATOR ---")
    try:
        length = int(input("Enter length (e.g., 24): "))
        if length < 8:
            print("[!] Warning: Passwords under 8 characters are weak.")
        num_only = input("Numbers only? (y/n): ").strip().lower() == "y"
        chars = string.digits if num_only else (string.ascii_letters + string.digits + "!@#$%^&*()-_=+")
        pwd = "".join(secrets.choice(chars) for _ in range(length))
        print(f"\nGenerated Password:\n{pwd}")
    except ValueError:
        print("[-] Please enter a valid number.")


import re
import socket
import ssl
from urllib.parse import urlparse


def _probe_tls_details(hostname, port=443):
    info = {
        "cert_status": "Valid TLS Certificate",
        "version": "Unknown",
        "cipher": "Unknown",
        "subject": "N/A",
        "issuer": "N/A",
        "expires": "N/A",
        "legacy_protos": [],
        "weak_ciphers": [],
    }

    strict_ctx = ssl.create_default_context()
    for attempt in range(2):
        try:
            with socket.create_connection((hostname, port), timeout=6) as sock:
                with strict_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    info["cert_status"] = "Valid TLS Certificate"
                    info["version"] = ssock.version()
                    c = ssock.cipher()
                    info["cipher"] = f"{c[0]} ({c[2]}-bit)" if c else "Unknown"
                    cert = ssock.getpeercert()
                    subj = dict(item for rdn in cert.get("subject", ()) for item in rdn)
                    iss = dict(item for rdn in cert.get("issuer", ()) for item in rdn)
                    info["subject"] = subj.get("commonName", "No CN")
                    info["issuer"] = iss.get("commonName", iss.get("organizationName", "Unknown"))
                    info["expires"] = cert.get("notAfter", "Unknown")
                    break
        except ssl.SSLCertVerificationError as e:
            info["cert_status"] = f"INVALID CERT: {e.verify_message} (code {e.verify_code})"
            break
        except Exception as e:
            info["cert_status"] = f"TLS HANDSHAKE ERROR: {e}"

    if info["version"] == "Unknown":
        unverified_ctx = ssl._create_unverified_context()
        try:
            with socket.create_connection((hostname, port), timeout=6) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    info["version"] = ssock.version()
                    c = ssock.cipher()
                    info["cipher"] = f"{c[0]} ({c[2]}-bit)" if c else "Unknown"
        except Exception:
            pass

    for label, proto in [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]:
        try:
            ctx = ssl._create_unverified_context()
            ctx.minimum_version = proto
            ctx.maximum_version = proto
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((hostname, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname):
                    info["legacy_protos"].append(label)
        except Exception:
            pass

    for weak in ("RC4", "3DES", "NULL", "EXPORT", "MD5", "ADH"):
        try:
            ctx = ssl._create_unverified_context()
            ctx.set_ciphers(f"{weak}:@SECLEVEL=0")
            with socket.create_connection((hostname, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname):
                    info["weak_ciphers"].append(weak)
        except Exception:
            pass

    return info


def header_recon():
    print("\n--- HTTP SECURITY HEADER & TLS/SERVER RECON ---")
    target = input("Enter target URL (e.g., https://badssl.com): ").strip()
    if not target.startswith("http"):
        target = "https://" + target

    results = []
    parsed_initial = urlparse(target)
    is_https = parsed_initial.scheme.lower() == "https"

    try:
        res = SESSION.get(target, timeout=10, verify=True)
        if res.url.lower().startswith("https://") and not is_https:
            is_https = True
            results.append("Upgrade Check: HTTP -> HTTPS Redirect ACTIVE")
        elif not is_https:
            results.append("Upgrade Check: Plain HTTP (No HTTPS Redirect)")
    except requests.exceptions.SSLError:
        try:
            res = SESSION.get(target, timeout=10, verify=False)
        except Exception as e:
            print(f"[!] HTTP fetch failed ({e}) - running low-level TLS cipher/protocol probe...")
            tls = _probe_tls_details(parsed_initial.hostname, parsed_initial.port or 443)
            results.append(f"TLS Status: {tls["cert_status"]}")
            results.append(f"Negotiated TLS: {tls["version"]} | Cipher: {tls["cipher"]}")
            results.append(f"Legacy Protocols Accepted: {", ".join(tls["legacy_protos"]) if tls["legacy_protos"] else "None (Safe)"}")
            results.append(f"Weak Ciphers Accepted: {", ".join(tls["weak_ciphers"]) if tls["weak_ciphers"] else "None (Safe)"}")
            for line in results:
                print(f"[*] {line}")
            save_report(target, "HTTP Security Header & TLS Recon", results)
            return
    except Exception as e:
        print(f"[-] Connection error: {e}")
        return

    final_parsed = urlparse(res.url)
    if final_parsed.scheme.lower() == "https":
        host = final_parsed.hostname
        port = final_parsed.port or 443
        tls = _probe_tls_details(host, port)
        results.append(f"TLS Status: {tls['cert_status']}")
        results.append(f"Negotiated TLS: {tls['version']} | Cipher: {tls['cipher']}")
        results.append(f"Cert Subject: {tls['subject']} | Issuer: {tls['issuer']} | Expires: {tls['expires']}")
        results.append(
            f"Legacy Protocols Accepted: {', '.join(tls['legacy_protos']) if tls['legacy_protos'] else 'None (Safe)'}"
        )
        results.append(
            f"Weak Ciphers Accepted: {', '.join(tls['weak_ciphers']) if tls['weak_ciphers'] else 'None (Safe)'}"
        )
    else:
        results.append("TLS Status: No TLS (Unencrypted Plain HTTP)")

    h = res.headers
    results.append(f"Status Code: {res.status_code}")
    results.append(f"Server: {h.get('Server', 'Hidden/Not Disclosed')}")
    results.append(f"Powered-By: {h.get('X-Powered-By', 'Hidden/Not Disclosed')}")

    hsts = h.get("Strict-Transport-Security")
    if not hsts:
        results.append("Strict-Transport-Security: MISSING")
    elif final_parsed.scheme.lower() == "http":
        results.append("Strict-Transport-Security: PRESENT BUT IGNORED (Sent over plain HTTP)")
    elif "max-age=0" in hsts.replace(" ", "").lower():
        results.append("Strict-Transport-Security: WEAK (max-age=0 disables HSTS)")
    else:
        results.append(f"Strict-Transport-Security: PRESENT ({hsts})")

    csp = h.get("Content-Security-Policy")
    if not csp:
        results.append("Content-Security-Policy: MISSING")
    else:
        weak_csp = [w for w in ("unsafe-inline", "unsafe-eval", "http:") if w in csp.lower()]
        if weak_csp:
            results.append(f"Content-Security-Policy: WEAK ({', '.join(weak_csp)})")
        else:
            results.append("Content-Security-Policy: PRESENT (Strict)")

    for hdr in ("X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"):
        results.append(f"{hdr}: {'PRESENT' if hdr in h else 'MISSING'}")

    if final_parsed.scheme.lower() == "https":
        mixed_urls = re.findall(r'(?:src|href|action)=["\'](http://[^"\']+)["\']', res.text, re.I)
        if mixed_urls:
            results.append(f"Mixed Content: VULNERABLE ({len(set(mixed_urls))} plain http:// asset/form links found)")
        else:
            results.append("Mixed Content: Clean (No http:// subresources)")

    print()
    for line in results:
        print(f"[*] {line}")

    save_report(target, "Header & TLS Recon", results)



def smart_dir():
    print("\n--- SMART MULTITHREADED DIRECTORY SCANNER ---")
    target = input("Enter target URL (e.g., https://badssl.com): ").strip().rstrip("/")
    if not target.startswith("http"):
        target = "https://" + target

    try:
        fake_res = SESSION.get(f"{target}/nonexistent_probe_{secrets.token_hex(4)}", timeout=8, verify=False)
        baseline_status = fake_res.status_code
        baseline_len = len(fake_res.text)
        print(f"[*] Soft-404 Baseline: HTTP {baseline_status} ({baseline_len} bytes)")
    except Exception as e:
        print(f"[-] Could not reach target: {e}")
        return

    default_paths = (
        "robots.txt", "sitemap.xml", ".well-known/security.txt",
        "admin", "login", "dashboard", ".env", ".git/config",
        "backup.zip", "api", "swagger", "docs", "portal",
        "dev", "test", "metrics", "config.php", "server-status"
    )
    paths = load_wordlist(default_paths)
    findings = []

    def check_path(p):
        p = p.lstrip("/")
        url = f"{target}/{p}"
        try:
            r = SESSION.get(url, timeout=6, allow_redirects=False, verify=False)
            size = len(r.text)
            if r.status_code == 200 and not (r.status_code == baseline_status and abs(size - baseline_len) <= 50):
                msg = f"[200 OK] {url} (Size: {size} bytes)"
                print(msg)
                findings.append(msg)
            elif r.status_code in (301, 302, 307, 308):
                msg = f"[REDIRECT {r.status_code}] {url} -> {r.headers.get('Location')}"
                print(msg)
                findings.append(msg)
            elif r.status_code in (401, 403):
                msg = f"[{r.status_code} RESTRICTED] {url}"
                print(msg)
                findings.append(msg)
        except Exception:
            pass

    print(f"[*] Scanning {len(paths)} paths...\n")
    with ThreadPoolExecutor(max_workers=10) as ex:
        ex.map(check_path, paths)

    if findings:
        save_report(target, "Directory Scan", findings)
    else:
        print("\n[*] No exposed sensitive paths detected.")


def get_vhost_fingerprint(host):
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{host}", headers={"User-Agent": USER_AGENT}, timeout=5, allow_redirects=False, verify=True)
            return (r.status_code, len(r.text), True)
        except requests.exceptions.SSLError:
            try:
                r = requests.get(f"{scheme}://{host}", headers={"User-Agent": USER_AGENT}, timeout=5, allow_redirects=False, verify=False)
                return (r.status_code, len(r.text), False)
            except Exception:
                continue
        except Exception:
            continue
    return None


def sub_finder():
    print("\n--- SMART DNS & VHOST SUBDOMAIN FINDER ---")
    raw = input("Enter root domain (e.g., badssl.com): ").strip()
    domain = clean_host(raw)

    wildcard_ips = set()
    wildcard_http = set()

    for _ in range(2):
        fake_host = f"wc-{secrets.token_hex(6)}.{domain}"
        try:
            _, _, ips = socket.gethostbyname_ex(fake_host)
            wildcard_ips.update(ips)
            fp = get_vhost_fingerprint(fake_host)
            if fp:
                wildcard_http.add((fp[0], fp[1]))
        except socket.gaierror:
            pass

    if wildcard_ips:
        print(f"[!] Wildcard DNS detected ({', '.join(wildcard_ips)}) - filtering catch-all noise...")
    else:
        print("[+] No Wildcard DNS detected - all DNS hits are genuine.")

    default_subs = (
        "www", "api", "dev", "test", "staging", "admin", "portal",
        "dashboard", "login", "mail", "blog", "docs", "support",
        "status", "beta", "app", "cdn", "auth", "vpn", "shop",
        "expired", "self-signed", "wrong.host", "http", "revoked"
    )
    subs = load_wordlist(default_subs)
    findings = []

    def check_sub(s):
        host = f"{s}.{domain}"
        try:
            _, _, ips = socket.gethostbyname_ex(host)
            ip_str = ", ".join(ips)

            if not set(ips).issubset(wildcard_ips):
                msg = f"[LIVE - UNIQUE IP] {host} -> {ip_str}"
                print(msg)
                findings.append(msg)
                return

            fp = get_vhost_fingerprint(host)
            if fp:
                status_code, body_len, tls_ok = fp
                is_wildcard_page = any(
                    status_code == w_status and abs(body_len - w_len) <= 50
                    for w_status, w_len in wildcard_http
                )
                if not is_wildcard_page and status_code != 421:
                    tls_note = "" if tls_ok else " [INVALID TLS]"
                    msg = f"[LIVE - VHOST] {host} -> {ip_str} (HTTP {status_code}, {body_len} bytes){tls_note}"
                    print(msg)
                    findings.append(msg)
        except socket.gaierror:
            pass

    print(f"\n[*] Scanning {len(subs)} subdomains...\n")
    with ThreadPoolExecutor(max_workers=12) as ex:
        ex.map(check_sub, subs)

    if findings:
        save_report(domain, "Subdomain & VHost Discovery", findings)
    else:
        print("\n[*] No unique non-wildcard subdomains detected.")


def grab_banner(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            s.connect((ip, port))
            if port in (80, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(128).decode("utf-8", errors="ignore").strip()
            first_line = data.splitlines()[0] if data else ""
            return first_line[:60]
    except Exception:
        return ""


def port_scanner():
    print("\n--- FAST TCP PORT & BANNER SCANNER ---")
    raw = input("Enter target domain or IP (e.g., badssl.com): ").strip()
    target = clean_host(raw)

    try:
        ip = socket.gethostbyname(target)
        print(f"[*] Resolved {target} -> {ip}")
    except socket.gaierror:
        print("[-] Could not resolve target domain.")
        return

    common_ports = {
        21: "FTP",
        22: "SSH",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        443: "HTTPS",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        2121: "FTP-Alt",
        8080: "HTTP-Alt",
        8443: "HTTPS-Alt",
    }
    extra = input("Extra ports comma-separated (blank for none, e.g. 2121,9000): ").strip()
    if extra:
        for item in extra.split(","):
            item = item.strip()
            if item.isdigit() and 1 <= int(item) <= 65535:
                common_ports.setdefault(int(item), "Custom")
    findings = []

    def scan_port(port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1.5)
            if s.connect_ex((ip, port)) == 0:
                banner = grab_banner(ip, port)
                banner_str = f" | Banner: {banner}" if banner else ""
                msg = f"[OPEN] Port {port}/TCP ({common_ports.get(port, 'Unknown')}){banner_str}"
                print(msg)
                findings.append(msg)

    print(f"[*] Scanning {len(common_ports)} critical ports on {ip}...\n")
    with ThreadPoolExecutor(max_workers=min(32, len(common_ports))) as ex:
        ex.map(scan_port, common_ports.keys())

    if findings:
        save_report(target, "TCP Port Scan", findings)


import http.server
import socketserver
import struct
import threading
from collections import Counter

PROXY_HISTORY = []


class MiniBurpProxyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _handle_proxy_request(self):
        target_url = self.path
        if not target_url.startswith("http"):
            target_url = f"http://{self.headers.get('Host', '')}{self.path}"
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else None
        req_headers = {k: v for k, v in self.headers.items() if k.lower() not in ("proxy-connection", "host")}
        entry = {
            "id": len(PROXY_HISTORY) + 1,
            "method": self.command,
            "url": target_url,
            "headers": req_headers,
            "body": body.decode("utf-8", errors="ignore") if body else "",
        }
        PROXY_HISTORY.append(entry)
        print(f"[PROXY #{entry['id']}] {self.command} {target_url}")
        try:
            resp = requests.request(
                method=self.command, url=target_url, headers=req_headers,
                data=body, allow_redirects=False, timeout=10, verify=False,
            )
            self.send_response(resp.status_code)
            for k, v in resp.headers.items():
                if k.lower() not in ("transfer-encoding", "content-encoding", "connection"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp.content)))
            self.end_headers()
            self.wfile.write(resp.content)
        except Exception as e:
            self.send_error(502, f"Proxy Error: {e}")

    def do_GET(self): self._handle_proxy_request()
    def do_POST(self): self._handle_proxy_request()
    def do_HEAD(self): self._handle_proxy_request()
    def do_OPTIONS(self): self._handle_proxy_request()
    def do_PUT(self): self._handle_proxy_request()
    def do_DELETE(self): self._handle_proxy_request()


def start_intercept_proxy():
    port_str = input("Enter local proxy port (default 8888): ").strip()
    port = int(port_str) if port_str.isdigit() else 8888
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    try:
        server = socketserver.ThreadingTCPServer(("127.0.0.1", port), MiniBurpProxyHandler)
    except OSError as e:
        print(f"[-] Could not bind port {port}: {e}")
        return
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"\n[+] Mini-Burp Proxy listening on http://127.0.0.1:{port}")
    print(f"[*] Test with: curl -x http://127.0.0.1:{port} http://127.0.0")
    input("[*] Press Enter to stop proxy...\n")
    server.shutdown()
    server.server_close()


def smart_encode_url(raw_url):
    parts = urlsplit(raw_url.strip())
    encoded_query = quote(parts.query, safe="=&%+")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, encoded_query, parts.fragment))


def request_repeater():
    print("\n--- HTTP REQUEST REPEATER ---")
    rep_session = requests.Session()
    method, url, headers, body = "GET", "", {"User-Agent": USER_AGENT}, ""
    if PROXY_HISTORY:
        for item in PROXY_HISTORY[-15:]:
            print(f"  [{item['id']}] {item['method']} {item['url']}")
        pick = input("Enter History ID to load (or Enter for custom): ").strip()
        if pick.isdigit():
            m = next((x for x in PROXY_HISTORY if x["id"] == int(pick)), None)
            if m:
                method, url, headers, body = m["method"], m["url"], dict(m["headers"]), m["body"]
    if not url:
        url = input("Enter target URL (e.g., http://127.0.0.1:8080): ").strip()
        if not url.startswith("http"):
            url = "http://" + url
    while True:
        active_cookies = rep_session.cookies.get_dict()
        print(f"\n1. Method: {method} | 2. URL: {url}")
        print(f"3. Headers: {headers}")
        print(f"4. Body: {body or '<empty>'} | Cookies: {active_cookies or '<none>'}")
        print("5. [SEND REQUEST] | 6. Clear Cookies | 7. Back")
        act = input("Select (1-7): ").strip()
        if act == "1":
            method = input("Method (GET/POST/HEAD/OPTIONS/PUT/DELETE): ").strip().upper() or method
        elif act == "2":
            new_url = input("URL: ").strip()
            if new_url:
                url = new_url if new_url.startswith("http") else "http://" + new_url
        elif act == "3":
            h = input("Header 'Key: Value' (or 'clear'): ").strip()
            if h.lower() == "clear":
                headers = {}
            elif ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()
        elif act == "4":
            b = input("Body (or 'clear'): ").strip()
            body = "" if b.lower() == "clear" else b
        elif act == "5":
            try:
                clean_url = smart_encode_url(url)
                r = rep_session.request(
                    method,
                    clean_url,
                    headers=headers,
                    data=body.encode() if body else None,
                    allow_redirects=False,
                    timeout=10,
                    verify=False,
                )
                print(f"\n<<< HTTP {r.status_code} ({len(r.content)} bytes) >>>")
                for hk, hv in r.headers.items():
                    print(f"{hk}: {hv}")
                print("\n" + r.text[:1500])
                save_report(clean_url, "Repeater Replay", [f"{method} {clean_url} -> HTTP {r.status_code}"])
            except Exception as e:
                print(f"[-] Error: {e}")
        elif act == "6":
            rep_session.cookies.clear()
            print("[*] Session cookies cleared.")
        elif act == "7":
            break


def mini_burp_menu():
    while True:
        print("\n--- MINI-BURP (PROXY & REPEATER) ---\n1. Start HTTP Proxy (8888)\n2. Request Repeater\n3. View History\n4. Back")
        s = input("Select (1-4): ").strip()
        if s == "1": start_intercept_proxy()
        elif s == "2": request_repeater()
        elif s == "3":
            for i in PROXY_HISTORY: print(f"[{i['id']}] {i['method']} {i['url']}")
            if not PROXY_HISTORY: print("[*] Empty.")
        elif s == "4": break


def extract_dns_name(payload):
    try:
        idx, labels = 12, []
        while idx < len(payload):
            ln = payload[idx]
            if ln == 0 or (ln & 0xC0) == 0xC0: break
            idx += 1
            labels.append(payload[idx:idx + ln].decode("utf-8", errors="ignore"))
            idx += ln
        return ".".join(labels)
    except Exception:
        return ""


def pcap_analyzer():
    print("\n--- MINI-WIRESHARK: PCAP TRAFFIC ANALYZER ---")
    path = os.path.expanduser(input("Enter .pcap file path: ").strip())
    if not os.path.isfile(path):
        print(f"[-] File not found: {path}")
        return
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24: return
        magic = struct.unpack("<I", gh[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else (">" if magic in (0xD4C3B2A1, 0x4D3CB2A1) else "")
        if not endian:
            print("[-] Use standard .pcap format (not .pcapng).")
            return
        linktype = struct.unpack(endian + "IHHiIII", gh)[-1]
        total, protos, talkers, ports, dns_q = 0, Counter(), Counter(), Counter(), set()
        http_reqs, http_resps, leak_alerts = [], [], []
        secret_markers = ("DB_PASSWORD=", "API_KEY=", "SECRET=", "TOKEN=", "AUTHORIZATION:", "PASSWD=", "PASSWORD=")
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            incl = struct.unpack(endian + "IIII", ph)[2]
            pkt = f.read(incl)
            if len(pkt) < incl: break
            total += 1
            eth = struct.unpack("!H", pkt[12:14])[0] if (linktype == 1 and len(pkt) >= 14) else 0
            off = 14 if (linktype == 1 and eth == 0x0800) else (0 if linktype == 101 else -1)
            if off < 0 or len(pkt) < off + 20 or (pkt[off] >> 4) != 4: continue
            ihl, pnum = (pkt[off] & 0x0F) * 4, pkt[off + 9]
            sip, dip = socket.inet_ntoa(pkt[off + 12:off + 16]), socket.inet_ntoa(pkt[off + 16:off + 20])
            talkers[f"{sip} -> {dip}"] += 1
            l4 = off + ihl
            if pnum == 6 and len(pkt) >= l4 + 20:
                protos["TCP"] += 1
                sp, dp = struct.unpack("!HH", pkt[l4:l4 + 4])
                ports[dp] += 1
                data = pkt[l4 + ((pkt[l4 + 12] >> 4) * 4):]
                if data:
                    text = data.decode("utf-8", errors="ignore")
                    tlines = text.splitlines()
                    first = tlines[0] if tlines else ""
                    if any(first.startswith(m) for m in ("GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ")):
                        host_hdr = next((l.split(":", 1)[1].strip() for l in tlines[1:10] if l.lower().startswith("host:")), dip)
                        http_reqs.append(f"[REQ] {sip}:{sp} -> {host_hdr}:{dp} | {first[:75]}")
                    elif first.startswith("HTTP/1."):
                        status_note = "EXPOSED 200 OK" if " 200 " in first else "BLOCKED/OTHER"
                        http_resps.append(f"[RESP - {status_note}] {sip}:{sp} -> {dip}:{dp} | {first[:65]}")
                    for marker in secret_markers:
                        if marker in text.upper():
                            leak_alerts.append(f"[!] CLEARTEXT SECRET ({marker}) in {sip}:{sp} -> {dip}:{dp}")
            elif pnum == 17 and len(pkt) >= l4 + 8:
                protos["UDP"] += 1
                sp, dp = struct.unpack("!HH", pkt[l4:l4 + 4])
                ports[dp] += 1
                if dp == 53 and len(pkt) > l4 + 20:
                    q = extract_dns_name(pkt[l4 + 8:])
                    if q: dns_q.add(q)
    summary = [
        f"Packets: {total}",
        f"Protocols: {dict(protos)}",
        f"Top Ports: {dict(ports.most_common(6))}",
        f"Top Talkers: {dict(talkers.most_common(5))}",
        f"DNS Queries: {chr(44).join(sorted(dns_q)[:12]) or chr(78)+chr(111)+chr(110)+chr(101)}",
        f"HTTP Requests: {len(http_reqs)} | HTTP Responses: {len(http_resps)} | Secret Alerts: {len(leak_alerts)}",
    ]
    print("")
    for s in summary: print(f"[*] {s}")
    for r in http_reqs[:10]: print(f"    {r}")
    for rp in http_resps[:10]: print(f"    {rp}")
    for al in leak_alerts[:10]: print(f"    {al}")
    save_report(os.path.basename(path), "PCAP Analysis", summary + http_reqs[:10] + http_resps[:10] + leak_alerts[:10])



def pass_and_hash_menu():
    while True:
        print("\n--- CRYPTOGRAPHIC PASSWORD & HASH SUITE ---")
        print("1. Cryptographic Password Generator")
        print("2. Offline Password Hasher & Hash Identifier")
        print("3. Back to Main Menu")
        sub = input("Select (1-3): ").strip()
        if sub == "1":
            pass_gen()
        elif sub == "2":
            run_hash_suite()
        elif sub == "3":
            break

def main():
    while True:
        print("\n=========================================\n   TERMUX MOBILE SECURITY TOOLKIT v6.0\n=========================================")
        print("1. Cryptographic Password Generator\n2. HTTP Security Header & TLS Recon\n3. Smart Multithreaded Directory Scanner")
        print("4. Smart DNS & VHost Subdomain Finder\n5. Fast TCP Port & Banner Scanner\n6. Set Bug Bounty User-Agent Handle")
        print("7. Mini-Burp: HTTP Proxy & Request Repeater\n8. Mini-Wireshark: PCAP Traffic Analyzer")
        print("9. Automated Report & Gmail Disclosure Engine\n10. APK Static Endpoint & Secret Extractor\n11. Exit\n=========================================")
        c = input("Select an option (1-11): ").strip()
        if c == "1": pass_and_hash_menu()
        elif c == "2": header_recon()
        elif c == "3": smart_dir()
        elif c == "4": sub_finder()
        elif c == "5": port_scanner()
        elif c == "6": set_user_agent()
        elif c == "7": mini_burp_menu()
        elif c == "8": pcap_analyzer()
        elif c == "9": run_reporting_engine(USER_AGENT)
        elif c == "10": run_apk_module(save_report)
        elif c == "11": break
        else: print("\n[-] Invalid choice.")


if __name__ == "__main__":
    main()
