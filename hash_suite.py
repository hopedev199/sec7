import hashlib
import hmac
import math
import os
import re
import getpass

HASH_SIGNATURES = [
    (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^pbkdf2:sha256:\d+\$", "Werkzeug / Python PBKDF2-SHA256"),
    (r"^scrypt:\d+:\d+:\d+\$", "Python / Werkzeug scrypt"),
    (r"^pbkdf2_sha256\$\d+\$", "Django PBKDF2-SHA256"),
    (r"^eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$", "JWT (JSON Web Token)"),
    (r"^[a-fA-F0-9]{32}$", "MD5 / NTLM (128-bit)"),
    (r"^[a-fA-F0-9]{40}$", "SHA-1 (160-bit)"),
    (r"^[a-fA-F0-9]{64}$", "SHA-256 (256-bit)"),
    (r"^[a-fA-F0-9]{128}$", "SHA-512 (512-bit)"),
]

def calculate_entropy(password: str) -> float:
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^a-zA-Z0-9]", password): pool += 32
    return round(len(password) * math.log2(pool), 1) if pool else 0.0

def hash_password(pw: str):
    raw = pw.encode("utf-8")
    salt = os.urandom(16)
    pbkdf2 = hashlib.pbkdf2_hmac("sha256", raw, salt, 260000).hex()
    scrypt_hash = hashlib.scrypt(raw, salt=salt, n=16384, r=8, p=1).hex()

    print(f"\n[*] Entropy Score : {calculate_entropy(pw)} bits")
    print(f"[+] MD5           : {hashlib.md5(raw).hexdigest()}")
    print(f"[+] SHA-1         : {hashlib.sha1(raw).hexdigest()}")
    print(f"[+] SHA-256       : {hashlib.sha256(raw).hexdigest()}")
    print(f"[+] SHA-512       : {hashlib.sha512(raw).hexdigest()}")
    print(f"[+] Salt (Hex)    : {salt.hex()}")
    print(f"[+] PBKDF2-SHA256 : pbkdf2:sha256:260000${salt.hex()}${pbkdf2}")
    print(f"[+] scrypt        : scrypt:16384:8:1${salt.hex()}${scrypt_hash}")

def identify_hash(sample: str):
    matches = [name for pattern, name in HASH_SIGNATURES if re.match(pattern, sample)]
    if matches:
        print(f"\n[+] Possible Hash Type(s): {', '.join(matches)}")
    else:
        print(f"\n[-] Unknown format (Length: {len(sample)} chars)")

def run_hash_suite():
    while True:
        print("\n--- OFFLINE PASSWORD HASHER & IDENTIFIER ---")
        print("1. Hash a Password (Visible input)")
        print("2. Hash a Password (Hidden/Masked input)")
        print("3. Identify an Unknown Hash")
        print("4. Back / Exit")
        choice = input("Select (1-4): ").strip()

        if choice == "1":
            pw = input("Paste or type password: ")
            if pw: hash_password(pw)
        elif choice == "2":
            pw = getpass.getpass("Paste password (hidden): ")
            if pw: hash_password(pw)
        elif choice == "3":
            h = input("Paste hash to identify: ").strip()
            if h: identify_hash(h)
        elif choice == "4":
            break

if __name__ == "__main__":
    run_hash_suite()
