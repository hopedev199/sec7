import os
import re
import socket
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse

NOISE_DOMAINS = {
    "://android.com",
    "://adobe.com",
    "xmlpull.org",
    "xml.org",
    "www.w3.org",
    "purl.org",
    "apache.org",
    "android.com",
    "://android.com",
    "://android.com",
    "crbug.com",
    "://swmansion.com",
    "expo.dev", "youtrack.jetbrains.com", "ns.adobe.com","docs.swmansion.com","googleapis.com",
    "expo.fyi",
    "github.com",
    "goo.gle",
    "://google.com",
    "://google.com",
    "://google.com",
    "google.com",
    "gstatic.com",
    "stackoverflow.com",
    "://jetbrains.com",
    "classic-assets.eascdn.net",
    "reactnative.dev",
    "react.dev",
    "reactnavigation.org",
    "facebook.com",
    "example.com",
    "filesystem.local",
}

HERMES_GLUE_REGEX = re.compile(
    r"^www\.(?:world|recent|years|css|icon|hortcut|interpreta\w*|language|style|text-decoration|text|wencodeuri\w*|c)[^a-z0-9.-]*$",
    re.IGNORECASE,
)

PATTERNS = {
    "URLs": re.compile(
        r"https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,10}(?::\d{1,5})?(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?"
    ),
    "API_Paths": re.compile(
        r"[\"'](/api/v?\d*/[a-zA-Z0-9._~/{}-]+|/v\d+/[a-zA-Z0-9._~/{}-]+|/graphql)[\"']"
    ),
    "Firebase_DB": re.compile(r"https://[a-zA-Z0-9-]+\.firebaseio\.com"),
    "AWS_S3": re.compile(r"https?://[a-zA-Z0-9.-]+\.s3[a-zA-Z0-9.-]*\.amazonaws\.com"),
    "Google_API_Key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "AWS_Access_Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Bearer_Or_JWT": re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}"),
    "Private_Key_Header": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "Google_OAuth_Client": re.compile(r"[0-9]+-[a-zA-Z0-9_]+\.apps\.googleusercontent\.com"),
    "Env_Secret_Leak": re.compile(
        r'''(?:OPENAI_API_KEY|SUPABASE_SERVICE_ROLE|STRIPE_SECRET|DATABASE_URL|JWT_SECRET|APP_SECRET)\s*[:=]\s*["'][^"']{8,}["']'''
    ),
    "Cleartext_HTTP": re.compile(
        r'''http://(?!schemas\.android\.com|ns\.adobe\.com|xmlpull\.org|xml\.org|www\.w3\.org|purl\.org|apache\.org|localhost|127\.0\.0\.1)(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,10}[^\s"'<>]*'''
    ),
}

DANGEROUS_PERMISSIONS = {
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
}


def is_noise_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host or HERMES_GLUE_REGEX.match(host):
            return True
        if url.startswith("https://googleapis.com"):
            return True
        return any(host == d or host.endswith("." + d) for d in NOISE_DOMAINS)
    except Exception:
        return True


def audit_manifest(zf: zipfile.ZipFile) -> dict:
    audit = {"Permissions": [], "Security_Flags": [], "Deep_Links": []}
    if "AndroidManifest.xml" not in zf.namelist():
        return audit

    raw = zf.read("AndroidManifest.xml")
    utf8_strings = set(re.findall(rb"[\x20-\x7E]{4,}", raw))
    utf16_strings = set()
    for match in re.findall(rb"(?:[\x20-\x7E]\x00){4,}", raw):
        try:
            utf16_strings.add(match.decode("utf-16le").encode("utf-8"))
        except Exception:
            pass

    all_strings = {s.decode("utf-8", errors="ignore") for s in (utf8_strings | utf16_strings)}

    for s in sorted(all_strings):
        if s in DANGEROUS_PERMISSIONS:
            audit["Permissions"].append(f"[HIGH-PRIV] {s}")
        elif s.startswith("android.permission."):
            audit["Permissions"].append(s)

    flag_checks = {
        "debuggable": "[WARN] 'debuggable' attribute present in Manifest (ensure false in prod)",
        "allowBackup": "[WARN] 'allowBackup' attribute present (adb backup may extract app data)",
        "usesCleartextTraffic": "[WARN] 'usesCleartextTraffic' attribute present (allows unencrypted HTTP)",
        "testOnly": "[INFO] 'testOnly' flag present (development/staging build)",
    }
    for flag, msg in flag_checks.items():
        if flag in all_strings:
            audit["Security_Flags"].append(msg)

    for s in sorted(all_strings):
        if re.match(r"^[a-z][a-z0-9+.-]{2,25}$", s) and ("saferoad" in s or "exp+" in s):
            audit["Deep_Links"].append(f"Custom Scheme: {s}://")

    return audit


def check_firebase_read(firebase_urls: list) -> list:
    alerts = []
    if not firebase_urls:
        return alerts
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=2).close()
    except OSError:
        print("\n[-] Offline mode detected: skipping live Firebase HTTP probe.")
        return alerts

    print("\n[*] Checking extracted Firebase URLs (safe read-only check)...")
    for url in firebase_urls:
        test_url = f"{url.rstrip('/')}/.json?shallow=true"
        try:
            req = urllib.request.Request(test_url, headers={"User-Agent": "Security-Research-Check"})
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status == 200:
                    msg = f"[!] POTENTIAL PUBLIC FIREBASE READ: {test_url}"
                    print(msg)
                    alerts.append(msg)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                print(f"[OK] Protected ({e.code}): {url}")
        except Exception as e:
            print(f"[-] Could not reach {url}: {e}")
    return alerts



import hashlib

def audit_signing_cert(apk_path: str, zf: zipfile.ZipFile) -> list:
    findings = []
    cert_files = [n for n in zf.namelist() if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]

    with open(apk_path, "rb") as raw_apk:
        apk_bytes = raw_apk.read()
    has_v2_v3 = b"APK Sig Block 42" in apk_bytes

    if cert_files and has_v2_v3:
        findings.append("Signing Scheme: v1 (JAR) + v2/v3 (APK Signature Block)")
    elif has_v2_v3:
        findings.append("Signing Scheme: v2/v3 Only (Modern Android 11+ compatible)")
        # Locate APK Sig Block 42 and extract embedded X.509 DER certificate (starts with 0x30 0x82)
        magic_idx = apk_bytes.rfind(b"APK Sig Block 42")
        if magic_idx > 256:
            sig_region = apk_bytes[max(0, magic_idx - 8192):magic_idx]
            if b"Android Debug" in sig_region:
                findings.append("[WARN] v2/v3 Signed with Android Debug Keystore (CN=Android Debug) — do NOT ship to production")
            else:
                findings.append("[OK] Production/Custom Keystore (Not signed with Android Debug key)")
            dn_strings = re.findall(rb"[A-Za-z0-9 _.,@()=-]{4,60}", sig_region)
            readable = []
            for s in dn_strings:
                txt = s.decode("ascii", errors="ignore").strip()
                if any(k in txt for k in ("Android", "Expo", "EAS", "SafeRoad", "Debug", "Release", "US", "NG", "Lagos", "CN=", "O=")):
                    if txt not in readable and "APK Sig Block" not in txt:
                        readable.append(txt)
            if readable:
                findings.append("v2/v3 Signer Identity: " + " | ".join(readable[:6]))
    elif cert_files:
        findings.append("[WARN] Signing Scheme: v1 (JAR) Only — vulnerable to Janus signature bypass on older Android")
    else:
        findings.append("[CRITICAL] Unsigned APK — no v1 or v2/v3 signature detected")

    for cf in cert_files:
        cert_data = zf.read(cf)
        sha256_fp = hashlib.sha256(cert_data).hexdigest().upper()
        findings.append(f"Cert File: {cf} (SHA-256: {sha256_fp[:32]}...)")

        if b"Android Debug" in cert_data:
            findings.append("[WARN] Signed with Android Debug Keystore (CN=Android Debug) — do NOT ship to production")

        dn_strings = re.findall(rb"[A-Za-z0-9 _.,@()-]{4,60}", cert_data)
        readable = []
        for s in dn_strings:
            txt = s.decode("ascii", errors="ignore").strip()
            if any(k in txt for k in ("Android", "Expo", "EAS", "SafeRoad", "Debug", "Release", "US", "NG", "Lagos")):
                if txt not in readable:
                    readable.append(txt)
        if readable:
            findings.append("Cert Identity Strings: " + " | ".join(readable[:6]))

    return findings

def scan_apk(apk_path: str):
    if not os.path.isfile(apk_path):
        print(f"[!] File not found: {apk_path}")
        return None

    if not zipfile.is_zipfile(apk_path):
        print("[!] Invalid APK or corrupted ZIP archive.")
        return None

    findings = {key: set() for key in PATTERNS}
    target_extensions = (".dex", ".arsc", ".xml", ".json", ".properties", ".js", ".bundle", ".hbc")

    print(f"[*] Scanning APK: {os.path.basename(apk_path)} ...")

    with zipfile.ZipFile(apk_path, "r") as zf:
        for entry in zf.namelist():
            if not entry.lower().endswith(target_extensions):
                continue
            try:
                data = zf.read(entry)
            except Exception:
                continue

            printable_chunks = re.findall(rb"[\x20-\x7E]{8,}", data)
            clean_text = "\n".join(chunk.decode("utf-8", errors="ignore") for chunk in printable_chunks)

            for label, regex in PATTERNS.items():
                for match in regex.findall(clean_text):
                    cleaned = match.strip("\"'").rstrip(".,;:)'\"")
                    if label in ("URLs", "Cleartext_HTTP") and is_noise_url(cleaned):
                        continue
                    findings[label].add(cleaned)

        manifest_findings = audit_manifest(zf)

    out = {k: sorted(v) for k, v in findings.items()}
    out["Manifest_Permissions"] = manifest_findings["Permissions"]
    out["Manifest_Flags"] = manifest_findings["Security_Flags"]
    out["Manifest_DeepLinks"] = manifest_findings["Deep_Links"]
    out["Signing_Certificate"] = audit_signing_cert(apk_path, zf)
    return out


def export_for_toolkit(findings: dict, apk_path: str):
    base_name = os.path.splitext(os.path.basename(apk_path))[0]
    out_file = f"{base_name}_recon.txt"

    hosts = set()
    for url in findings.get("URLs", []):
        parsed = urlparse(url)
        if parsed.netloc:
            hosts.add(f"{parsed.scheme}://{parsed.netloc}")

    with open(out_file, "w", encoding="utf-8") as f:
        f.write(f"=== APK RECON REPORT: {base_name} ===\n\n")
        f.write("[BASE HOSTS FOR DIRECTORY SCANNER / MINI-BURP]\n")
        for h in sorted(hosts):
            f.write(f"{h}\n")

        for category, items in findings.items():
            f.write(f"\n[{category}] ({len(items)})\n")
            for item in items:
                f.write(f"{item}\n")

    print(f"[+] Saved clean targets & findings to: {out_file}")


def run_apk_module(save_callback=None):
    print("\n--- APK STATIC ENDPOINT & SECRET EXTRACTOR ---")
    apk_path = input("Enter path to .apk file (e.g., /sdcard/Download/app.apk): ").strip()
    results = scan_apk(apk_path)

    if not results:
        return

    report_lines = []
    hosts = sorted({
        f"{urlparse(u).scheme}://{urlparse(u).netloc}"
        for u in results.get("URLs", [])
        if urlparse(u).netloc
    })
    if hosts:
        report_lines.append(f"Base Hosts ({len(hosts)}): " + ", ".join(hosts[:15]))

    for category, items in results.items():
        print(f"\n[+] {category}: {len(items)} found")
        if items:
            report_lines.append(f"[{category}] ({len(items)} found)")
        for item in items[:15]:
            print(f"    -> {item}")
            report_lines.append(f"  - {item}")
        if len(items) > 15:
            print(f"    ... ({len(items) - 15} more saved in report)")

    fb_alerts = check_firebase_read(results.get("Firebase_DB", []))
    report_lines.extend(fb_alerts)
    export_for_toolkit(results, apk_path)

    if save_callback and report_lines:
        save_callback(os.path.basename(apk_path), "APK Static Recon", report_lines)
        print("[+] Synced APK findings with Option 9 Reporting Engine!")


if __name__ == "__main__":
    run_apk_module()
