import glob
import json
import os
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage


class DisclosureReportEngine:
    def __init__(self, user_agent):
        self.user_agent = user_agent
        self.reports_dir = "disclosures"
        os.makedirs(self.reports_dir, exist_ok=True)

    def find_latest_scan_json(self):
        today_file = f"report_{datetime.now().strftime('%Y%m%d')}.json"
        if os.path.exists(today_file):
            return today_file
        files = sorted(glob.glob("report_*.json"), reverse=True)
        return files[0] if files else None

    def parse_and_clean(self, json_path, target_filter=None):
        with open(json_path, "r", encoding="utf-8") as f:
            entries = json.load(f)

        seen = set()
        structured_findings = []
        alert_keywords = (
            "[!]", "EXPOSED", "MISSING", "VULN", "CLEARTEXT",
            "EXPIRED", "WEAK", "200 OK", "OPEN", "SECRET"
        )

        for entry in entries:
            target = str(entry.get("target", "")).strip()
            module = str(entry.get("module", "Recon Module")).strip()
            lines = entry.get("findings", [])

            if target_filter and target_filter.lower() not in target.lower():
                continue

            for line in lines:
                clean_line = str(line).strip()
                if not clean_line:
                    continue

                unique_key = (target.lower(), module.lower(), clean_line.lower())
                if unique_key in seen:
                    continue
                seen.add(unique_key)

                upper_line = clean_line.upper()
                safe_negations = ("NO EXPOSED", "NO COMMON", "NONE (SAFE)", "PROPERLY RESTRICTED", "CLEAN (NO")
                if any(neg in upper_line for neg in safe_negations):
                    is_high_signal = False
                else:
                    is_high_signal = any(k in upper_line for k in alert_keywords)

                if any(k in upper_line for k in ("CLEARTEXT", "SECRET", ".ENV", ".GIT")):
                    severity = "High"
                elif is_high_signal:
                    severity = "Medium"
                else:
                    severity = "Informational"

                structured_findings.append({
                    "target": target,
                    "module": module,
                    "detail": clean_line,
                    "severity": severity,
                    "is_high_signal": is_high_signal,
                })

        return structured_findings

    def generate_markdown(self, target_org, primary_url, findings, custom_impact, custom_remediation):
        now_utc = datetime.now(timezone.utc)
        timestamp = now_utc.strftime("%Y-%m-%d %H:%M UTC")
        slug = now_utc.strftime("%Y%m%d_%H%M%S")
        safe_org = "".join(c if c.isalnum() else "_" for c in target_org)
        out_path = os.path.join(self.reports_dir, f"{safe_org}_Disclosure_{slug}.md")

        curl_target = primary_url if primary_url.startswith("http") else f"https://{primary_url}"
        curl_cmd = f'curl -i -s -H "User-Agent: {self.user_agent}" "{curl_target}"'

        lines = [
            f"# Vulnerability Disclosure Report — {target_org}",
            "",
            "| Report Metadata | Details |",
            "| :--- | :--- |",
            f"| **Target Organization** | `{target_org}` |",
            f"| **Primary Asset** | `{primary_url}` |",
            f"| **Researcher User-Agent** | `{self.user_agent}` |",
            f"| **Generated (UTC)** | {timestamp} |",
            f"| **Findings Included** | {len(findings)} |",
            "",
            "---",
            "",
            "## 1. Executive Summary",
            f"During authorized security testing against **{target_org}** (`{primary_url}`), "
            f"**{len(findings)}** security observation(s) were identified and verified. "
            "All requests were rate-limited and identified using the researcher User-Agent handle above.",
            "",
            "## 2. Security Impact",
            custom_impact,
            "",
            "## 3. Technical Findings & Evidence",
            ""
        ]

        for idx, item in enumerate(findings, start=1):
            lines.extend([
                f"### Finding #{idx} — [{item['severity'].upper()}] ({item['module']})",
                f"* **Target:** `{item['target']}`",
                f"* **Observation:** `{item['detail']}`",
                ""
            ])

        lines.extend([
            "## 4. Steps to Reproduce",
            "1. Run the following HTTP request from any terminal to reproduce the server behavior:",
            "```bash",
            curl_cmd,
            "```",
            "2. Review the returned HTTP status code, response headers, or exposed endpoint content.",
            "",
            "## 5. Recommended Remediation",
            custom_remediation,
            "",
            "---",
            "*Submitted in good faith under responsible vulnerability disclosure guidelines.*"
        ])

        content = "\n".join(lines)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(content)

        return out_path, content

    def send_gmail(self, sender_gmail, app_password, recipient, target_org, report_path, count):
        msg = EmailMessage()
        msg["Subject"] = f"[Security Disclosure] Vulnerability Report for {target_org} ({count} Finding(s))"
        msg["From"] = f"Security Researcher <{sender_gmail}>"
        msg["To"] = recipient

        body = (
            f"Hello {target_org} Security Team,\n\n"
            f"I am reaching out to responsibly disclose {count} security finding(s) discovered "
            f"during authorized testing on your infrastructure.\n\n"
            f"All test traffic used the following User-Agent header for transparency:\n"
            f"  {self.user_agent}\n\n"
            f"Please find the complete technical report attached ({os.path.basename(report_path)}), "
            "containing affected endpoints, reproduction steps, and remediation recommendations.\n\n"
            "Please let me know once your team has reviewed this report.\n\n"
            "Best regards,\n"
            f"{self.user_agent}\n"
        )
        msg.set_content(body)

        with open(report_path, "rb") as f:
            msg.add_attachment(
                f.read(),
                maintype="text",
                subtype="markdown",
                filename=os.path.basename(report_path)
            )

        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("://gmail.com", 465, context=context) as server:
            server.login(sender_gmail, app_password)
            server.send_message(msg)


def run_reporting_engine(current_user_agent):
    print("\n" + "=" * 52)
    print("  AUTOMATED REPORT & GMAIL DISCLOSURE ENGINE")
    print("=" * 52)

    engine = DisclosureReportEngine(user_agent=current_user_agent)
    latest_json = engine.find_latest_scan_json()

    if not latest_json:
        print("[-] No scan JSON files (report_YYYYMMDD.json) found yet.")
        print("[*] Run a scan (Options 2-8) first, then return here.")
        return

    print(f"[+] Loaded latest scan database: {latest_json}")
    target_filter = input("[?] Filter by target domain/IP (or press Enter for all): ").strip()

    all_findings = engine.parse_and_clean(latest_json, target_filter=target_filter or None)
    if not all_findings:
        print("[-] No matching findings found in that scan file.")
        return

    high_signal = [f for f in all_findings if f["is_high_signal"]]
    print(f"[*] Total deduplicated lines: {len(all_findings)} | High-signal alerts: {len(high_signal)}")

    mode = input("[?] Include High-signal alerts only (Recommended) or All scan lines? (1/2): ").strip()
    selected = high_signal if (mode != "2" and high_signal) else all_findings

    target_org = input("[?] Target Organization / Program Name: ").strip() or "Target Organization"
    primary_url = input("[?] Exact Vulnerable URL/Endpoint for curl PoC: ").strip() or selected[0]["target"]
    impact = input("[?] Security Impact (press Enter for default): ").strip() or (
        "Exposes sensitive server configuration, internal attack surface, or weakens transport/browser security."
    )
    remediation = input("[?] Recommended Fix (press Enter for default): ").strip() or (
        "Restrict public access to sensitive endpoints and enforce hardened server security headers and TLS settings."
    )

    report_path, preview = engine.generate_markdown(
        target_org=target_org,
        primary_url=primary_url,
        findings=selected,
        custom_impact=impact,
        custom_remediation=remediation
    )

    print("\n" + "-" * 52)
    print("REPORT PREVIEW:")
    print("-" * 52)
    print(preview)
    print("-" * 52)
    print(f"[+] Saved Markdown report to: {report_path}\n")

    print("HUMAN-IN-THE-LOOP APPROVAL:")
    print("  [y] Verify & Send Email via Gmail")
    print("  [s] Save File Only (For HackerOne / Bugcrowd web submission)")
    print("  [n] Discard Report (False Positive)")
    action = input("\nSelect action (y / s / n): ").strip().lower()

    if action == "y":
        recipient = input("  -> Recipient Security Email (e.g., security@domain.com): ").strip()
        sender = input("  -> Your Gmail Address: ").strip()
        app_pass = input("  -> 16-Character Gmail App Password: ").strip()
        try:
            print("[*] Sending via Gmail SSL...")
            engine.send_gmail(sender, app_pass, recipient, target_org, report_path, len(selected))
            print(f"[✓] Sent successfully to {recipient}!")
        except Exception as exc:
            print(f"[!] Gmail send error: {exc}")
            print(f"[*] Report remains saved at: {report_path}")

    elif action == "s":
        print(f"[✓] Report saved at '{report_path}'. Ready to paste into HackerOne/Bugcrowd!")

    else:
        if os.path.exists(report_path):
            os.remove(report_path)
        print("[x] Report discarded.")
