import os, re, json, hashlib, urllib.parse

def scan_js_endpoints(client, target_url, save_fn=None):
    print(f"\n[*] Fetching page for JS analysis: {target_url}")
    resp = client.safe_get(target_url)
    js_files = set(re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', resp.text))
    ep_pat = re.compile(r'["\']((?:/api/|/v[0-9]+/|/admin|/auth)[a-zA-Z0-9_\-/]+)["\']')
    sec_pat = re.compile(r'(?:api_key|apikey|secret|token|firebase|aws_access)["\']?\s*[:=]\s*["\']([a-zA-Z0-9_\-\.]{16,})["\']', re.I)
    lines = []

    for js in js_files:
        full_url = urllib.parse.urljoin(target_url, js)
        if not client.is_in_scope(full_url):
            continue
        try:
            code = client.safe_get(full_url).text
            eps, secs = set(ep_pat.findall(code)), set(sec_pat.findall(code))
            if eps or secs:
                print(f"\n[+] JS File: {full_url}")
                lines.append(f"JS File: {full_url}")
                for ep in eps:
                    print(f"    -> Endpoint: {ep}")
                    lines.append(f"Endpoint: {ep}")
                for s in secs:
                    print(f"    [!] Potential Secret: {s[:6]}...")
                    lines.append(f"Potential Secret: {s[:6]}...")
        except Exception as e:
            print(f"[-] Skipped {full_url}: {e}")

    if not lines:
        lines.append("No exposed JS endpoints or secrets found.")
    if save_fn:
        save_fn(target_url, "JS ENDPOINT & SECRET SCAN", lines)

def check_cors(client, target_url, save_fn=None):
    print(f"\n[*] Testing CORS policy & bypass vectors on: {target_url}")
    parsed = urllib.parse.urlparse(target_url)
    host = parsed.hostname or "target.com"

    test_origins = [
        ("Arbitrary Domain", "https://evil-attacker-test.com"),
        ("Null Origin (Sandbox Iframe)", "null"),
        ("Suffix Bypass", f"https://{host}.evil.com"),
        ("Prefix Bypass", f"https://evil{host}"),
    ]

    findings = []
    for label, origin in test_origins:
        try:
            resp = client.safe_get(target_url, headers={"Origin": origin})
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

            if acao == origin or (acao == "*" and origin == "https://evil-attacker-test.com"):
                sev = "HIGH (Credentials Allowed)" if acac == "true" else "MEDIUM/LOW (No Credentials)"
                msg = f"[{sev}] {label}: Origin '{origin}' -> ACAO='{acao}', ACAC='{acac or 'false'}'"
                print(f"[!] {msg}")
                findings.append(msg)
        except Exception as e:
            print(f"[-] Skipped {label}: {e}")

    if not findings:
        msg = "CORS properly restricted across arbitrary, null, prefix, and suffix origins."
        print(f"[+] {msg}")
        findings.append(msg)

    if save_fn:
        save_fn(target_url, "CORS MISCONFIGURATION CHECK", findings)


def audit_file_integrity(directory=".", baseline_path="data/baseline_hashes.json"):
    hashes = {}
    for root, _, files in os.walk(directory):
        if "__pycache__" in root or ".git" in root:
            continue
        for f_name in files:
            p = os.path.join(root, f_name)
            with open(p, "rb") as f:
                hashes[p] = hashlib.sha256(f.read()).hexdigest()
    if not os.path.exists(baseline_path):
        os.makedirs(os.path.dirname(baseline_path), exist_ok=True)
        with open(baseline_path, "w") as f:
            json.dump(hashes, f, indent=2)
        print(f"[+] Baseline created with {len(hashes)} files saved to {baseline_path}.")
        return
    with open(baseline_path, "r") as f:
        saved = json.load(f)
    mod = [p for p, h in hashes.items() if p in saved and saved[p] != h]
    add = [p for p in hashes if p not in saved]
    rem = [p for p in saved if p not in hashes]
    print(f"\n[*] Integrity Audit: {len(mod)} modified, {len(add)} added, {len(rem)} deleted.")
    for m in mod:
        print(f"    [!] MODIFIED: {m}")

def check_subdomain_takeover(client, target_url, save_fn=None):
    print(f"\n[*] Checking dangling service fingerprints on: {target_url}")
    sigs = {
        "GitHub Pages": "There isn't a GitHub Pages site here.",
        "Heroku": "No such app",
        "AWS S3": "NoSuchBucket",
        "Shopify": "Sorry, this shop is currently unavailable.",
        "Surge.sh": "project not found",
        "Bitbucket": "Repository not found",
        "Microsoft Azure": "404 Web Site not found",
        "Fastly": "Fastly error: unknown domain",
        "Netlify": "Not Found - Request ID",
        "Vercel": "The deployment could not be found on Vercel",
        "Pantheon": "404 error unknown site",
        "Zendesk": "Help Center Closed",
        "Tumblr": "Whatever you were looking for doesn't currently exist at this address.",
        "Cargo": "If you're moving your domain away from Cargo you must make this configuration through your registrar",
    }
    resp = client.safe_get(target_url)
    lines = []
    for svc, sig in sigs.items():
        if sig.lower() in resp.text.lower():
            msg = f"POTENTIAL SUBDOMAIN TAKEOVER ({svc}): Matched '{sig}'"
            print(f"[!] {msg}")
            lines.append(msg)
    if not lines:
        msg = "No common dangling cloud/SaaS takeover signatures detected."
        print(f"[+] {msg}")
        lines.append(msg)
    if save_fn:
        save_fn(target_url, "SUBDOMAIN TAKEOVER CHECK", lines)


def fingerprint_and_cve(client, target_url, save_fn=None):
    print(f"\n[*] Fingerprinting tech stack on: {target_url}")
    resp = client.safe_get(target_url)
    detected = [resp.headers[h] for h in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator") if h in resp.headers]
    detected.extend(re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', resp.text, re.I))
    if not detected:
        print("[-] No explicit version banners exposed.")
        return
    lines = []
    print("[+] Detected Technologies:")
    for tech in set(detected):
        print(f"    -> {tech}")
        lines.append(f"Detected Tech: {tech}")
        clean_tech = re.sub(r'\([^)]*\)', '', tech)
        q = re.sub(r'[^a-zA-Z0-9\.\s\-]', ' ', clean_tech).strip()
        try:
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            data = client.session.get(url, params={"keywordSearch": q, "resultsPerPage": 3}, timeout=12).json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                for v in vulns:
                    cid = v["cve"]["id"]
                    desc = v["cve"]["descriptions"][0]["value"][:100].replace("\n", " ")
                    print(f"       [CVE] {cid}: {desc}...")
                    lines.append(f"CVE: {cid} - {desc}")
            else:
                print("       [i] No immediate keyword CVE matches returned.")
        except Exception:
            print("       [i] Offline or NVD unreachable -- skipping external CVE lookup.")
            lines.append("NVD lookup skipped (offline).")
    if save_fn and lines:
        save_fn(target_url, "TECH-STACK & CVE FINGERPRINT", lines)
