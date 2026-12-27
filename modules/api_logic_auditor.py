import base64
import json
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor


def _raw_req(url, method="GET", data=None, token=None, cookie=None):
    headers = {"Content-Type": "application/json", "User-Agent": "TermuxSecurityToolkit/7.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cookie:
        headers["Cookie"] = cookie
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            raw = resp.read().decode(errors="ignore")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="ignore")
    except Exception as e:
        return 0, str(e)


def audit_api_logic(client, base_url, save_report):
    base_url = base_url.rstrip("/")
    if not client.is_in_scope(base_url):
        raise PermissionError(f"[BLOCKED] '{base_url}' is NOT in {client.scope_file}!")

    print(f"\n[*] Running Scope-Guarded API Logic, IDOR & Race-Condition Audit on {base_url}...")
    report_lines = []

    # Reset lab state if /reset endpoint exists (ignored cleanly on non-lab targets)
    _raw_req(f"{base_url}/reset", "POST")

    # 1. Obtain baseline low-privilege session (user_id=101)
    status, login_res = _raw_req(f"{base_url}/api/login", "POST", {"user_id": "101"})
    if status != 200 or not isinstance(login_res, dict) or "token" not in login_res:
        msg = f"[INFO] /api/login returned HTTP {status}; cannot run authenticated logic checks."
        print(msg)
        report_lines.append(msg)
        save_report(base_url, "API Logic, IDOR & Race-Condition Audit", report_lines)
        return

    token = login_res["token"]

    # 2. IDOR / BOLA Check (User 101 attempting to read User 102)
    s_idor, b_idor = _raw_req(
        f"{base_url}/api/profile?user_id=102",
        token=token,
        cookie="user_id=101; session_role=guest",
    )
    if s_idor == 200 and isinstance(b_idor, dict) and str(b_idor.get("user_id")) == "102":
        finding = f"[HIGH][IDOR/BOLA] User 101 accessed User 102 profile via GET /api/profile?user_id=102 (HTTP 200): {b_idor}"
    else:
        finding = f"[PASS][IDOR/BOLA] Cross-user profile access blocked (HTTP {s_idor})."
    print(finding)
    report_lines.append(finding)

    # 3. JWT alg:none Privilege Escalation Check
    h = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(b'{"sub":"101","role":"admin"}').rstrip(b"=").decode()
    forged_jwt = f"{h}.{p}."
    s_jwt, b_jwt = _raw_req(f"{base_url}/api/admin/vault", token=forged_jwt)
    if s_jwt == 200:
        finding = f"[CRITICAL][JWT-BYPASS] Unsigned 'alg:none' admin JWT accepted at /api/admin/vault (HTTP 200): {b_jwt}"
    else:
        finding = f"[PASS][JWT-BYPASS] Unsigned 'alg:none' admin JWT rejected (HTTP {s_jwt})."
    print(finding)
    report_lines.append(finding)

    # 4. Negative-Amount Payment Logic Check
    s_neg, b_neg = _raw_req(
        f"{base_url}/api/wallet/transfer",
        "POST",
        {"to_id": "102", "amount": -250},
        token=token,
    )
    if s_neg == 200:
        finding = f"[HIGH][BUSINESS-LOGIC] Negative transfer (-250) accepted at /api/wallet/transfer (HTTP 200): {b_neg}"
    else:
        finding = f"[PASS][BUSINESS-LOGIC] Negative transfer amount rejected (HTTP {s_neg})."
    print(finding)
    report_lines.append(finding)

    # Reset state before concurrent race-condition burst
    _raw_req(f"{base_url}/reset", "POST")
    _, fresh_login = _raw_req(f"{base_url}/api/login", "POST", {"user_id": "101"})
    fresh_token = fresh_login.get("token", token) if isinstance(fresh_login, dict) else token

    # 5. TOCTOU Race-Condition Burst (5 concurrent $1000 transfers from $1000 balance)
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = [
            ex.submit(
                _raw_req,
                f"{base_url}/api/wallet/transfer",
                "POST",
                {"to_id": "102", "amount": 1000},
                fresh_token,
            )
            for _ in range(5)
        ]
        statuses = [f.result()[0] for f in futs]

    success_count = statuses.count(200)
    if success_count > 1:
        finding = f"[CRITICAL][RACE-CONDITION] {success_count}/5 concurrent $1000 transfers succeeded on single $1000 balance! Statuses: {statuses}"
    else:
        finding = f"[PASS][RACE-CONDITION] Atomic lock enforced; only {success_count}/5 transfer succeeded. Statuses: {statuses}"
    print(finding)
    report_lines.append(finding)

    save_report(base_url, "API Logic, IDOR & Race-Condition Audit", report_lines)
    print("[+] Results saved to report.txt and JSON report via save_report().")
