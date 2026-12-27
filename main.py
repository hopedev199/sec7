import os
import sys

sys.path.insert(0, os.path.expanduser("~"))
import toolkit_v6 as v6

from core.scope_guard import ScopeGuardClient
from modules.api_logic_auditor import audit_api_logic
from modules.recon_suite import (
    scan_js_endpoints,
    check_cors,
    audit_file_integrity,
    check_subdomain_takeover,
    fingerprint_and_cve,
)

def main():
    client = ScopeGuardClient(scope_file="data/scope.txt", rate_limit_sec=1.0)
    
    while True:
        print("\n=================================================")
        print("   TERMUX MOBILE SECURITY TOOLKIT v7.0 (UNIFIED) ")
        print("=================================================")
        print(" --- CLASSIC RECON, TRAFFIC & REPORTING SUITE ---")
        print(" 1. Cryptographic Password Generator")
        print(" 2. HTTP Security Header & TLS Recon")
        print(" 3. Smart Multithreaded Directory Scanner")
        print(" 4. Smart DNS & VHost Subdomain Finder")
        print(" 5. Fast TCP Port & Banner Scanner")
        print(" 6. Set Bug Bounty User-Agent Handle")
        print(" 7. Mini-Burp: HTTP Proxy & Request Repeater")
        print(" 8. Mini-Wireshark: PCAP Traffic Analyzer")
        print(" 9. Automated Report & Gmail Disclosure Engine")
        print("10. APK Static Endpoint & Secret Extractor")
        print(" --- NEW v7.0 SCOPE-GUARDED & AUDIT SUITE ---")
        print("11. JS Endpoint & Secret Scraper (Scope-Guarded)")
        print("12. CORS Misconfiguration Checker (Scope-Guarded)")
        print("13. Subdomain Takeover Fingerprinter (Scope-Guarded)")
        print("14. Tech-Stack & NVD CVE Matcher (Scope-Guarded)")
        print("15. Local Workspace File Integrity Auditor")
        print("16. Manage Authorized Scope Domains (scope.txt)")
        print("17. API Logic, IDOR & Race-Condition Auditor (Scope-Guarded)")
        print("18. Exit")
        print("=================================================")
        
        choice = input("Select an option (1-18): ").strip()
        
        if choice == "1": v6.pass_and_hash_menu()
        elif choice == "2": v6.header_recon()
        elif choice == "3": v6.smart_dir()
        elif choice == "4": v6.sub_finder()
        elif choice == "5": v6.port_scanner()
        elif choice == "6": v6.set_user_agent()
        elif choice == "7": v6.mini_burp_menu()
        elif choice == "8": v6.pcap_analyzer()
        elif choice == "9": v6.run_reporting_engine(v6.USER_AGENT)
        elif choice == "10": v6.run_apk_module(v6.save_report)
        elif choice == "11":
            url = input("Enter target URL (e.g., http://127.0.0.1:5000): ").strip()
            try: scan_js_endpoints(client, url, v6.save_report)
            except Exception as e: print(f"[!] Error: {e}")
        elif choice == "12":
            url = input("Enter target URL (e.g., http://127.0.0.1:5000): ").strip()
            try: check_cors(client, url, v6.save_report)
            except Exception as e: print(f"[!] Error: {e}")
        elif choice == "13":
            url = input("Enter subdomain URL (e.g., http://127.0.0.1:5000): ").strip()
            try: check_subdomain_takeover(client, url, v6.save_report)
            except Exception as e: print(f"[!] Error: {e}")
        elif choice == "14":
            url = input("Enter target URL (e.g., http://127.0.0.1:5000): ").strip()
            try: fingerprint_and_cve(client, url, v6.save_report)
            except Exception as e: print(f"[!] Error: {e}")
        elif choice == "15":
            target_dir = input("Enter directory to audit (press Enter for current folder): ").strip() or "."
            audit_file_integrity(directory=target_dir)
        elif choice == "16":
            print("\nCurrent Allowed Domains in data/scope.txt:")
            for d in client.allowed_domains:
                print(f" - {d}")
            new_domain = input("\nAdd a new root domain (or press Enter to skip): ").strip().lower()
            if new_domain:
                with open("data/scope.txt", "a") as f:
                    f.write(f"\n{new_domain}\n")
                client.allowed_domains = client._load_scope()
                print(f"[+] Added '{new_domain}' to scope.")
        elif choice == "17":
            url = input("Enter target base URL (e.g., http://127.0.0.1:8080): ").strip()
            try: audit_api_logic(client, url, v6.save_report)
            except Exception as e: print(f"[!] Error: {e}")
        elif choice == "18":
            print("Exiting Toolkit v7.0. Stay safe!")
            break
        else:
            print("Invalid option. Please choose 1-18.")

if __name__ == "__main__":
    main()
