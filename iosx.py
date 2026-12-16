#!/usr/bin/env python3
"""
High-Speed Multi-Process Repository & Local .p12 Certificate Cracker
- Automatically clones & extracts GitHub repositories (including nested .zip archives)
- Harvests sidecar & repository passwords (e.g., password.txt -> NexCerts)
- Streams 115M+ smart & brute-force password candidates without RAM overhead
- Decrypts using multi-core ProcessPoolExecutor
- Exports passwordless .p12 certificates directly into ~/ish and removes cracked originals
"""

import os
import sys
import time
import shutil
import zipfile
import subprocess
import itertools
import string
import argparse
from datetime import datetime, timezone
from concurrent.futures import ProcessPoolExecutor, as_completed

try:
    from cryptography.hazmat.primitives.serialization import pkcs12, NoEncryption
except ImportError:
    print("[!] Missing 'cryptography' library. Install it via: pip install cryptography")
    sys.exit(1)

# ==============================================================================
# CONFIGURATION & PATHS (Auto-resolves to current user's home directory)
# ==============================================================================
HOME_DIR = os.path.expanduser("~")
REPO_URL = "https://github.com/NexSideloading/certificates.git"
TMP_REPO = "/tmp/nex_certs"

DEFAULT_SCAN_DIRS = [
    os.path.join(HOME_DIR, "ios_certs"),
    os.path.join(HOME_DIR, "ios"),
    TMP_REPO,
]

ISH_DIR = os.path.join(HOME_DIR, "ish")
REPORT_FILE = os.path.join(ISH_DIR, "cracked_report.txt")

# ==============================================================================
# HIGH-PRIORITY IOS / ENTERPRISE CERTIFICATE DICTIONARY
# ==============================================================================
IOS_WORDS = [
    "", "NexCerts", "nexcerts", "NexSideloading", "nex", "Nex",
    "AppleP12", "applep12", "applep12.com", "AppleP12.com", "t.me/AppleP12", "AppleP12_Bot",
    "1", "12", "123", "1234", "12345", "123456", "1234567", "12345678", "123456789", "1234567890",
    "0", "00", "000", "0000", "00000", "000000", "00000000",
    "1111", "111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888", "999999",
    "apple", "Apple", "APPLE", "apple123", "Apple123", "apple1234", "Apple1234", "apple@123", "Apple@123",
    "password", "Password", "PASSWORD", "pass", "Pass", "passwd", "123456a", "a123456", "12345678a",
    "qwerty", "qwerty123", "qwertyuiop", "1qaz2wsx", "1q2w3e4r", "1q2w3e4r5t", "qazwsx", "qazwsxedc",
    "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "admin", "Admin", "ADMIN", "root", "user", "test", "demo",
    "cert", "certs", "certificate", "p12", "P12", "ios", "iOS", "IOS", "iphone", "iPhone", "ipad",
    "sign", "signer", "signing", "enterprise", "dev", "developer", "distribution", "dist", "prod",
    "esign", "ESign", "gbox", "GBox", "scarlet", "Scarlet", "feather", "Feather", "altstore", "AltStore",
    "kravasign", "KravaSign", "maplesign", "MapleSign", "apptesters", "AppTesters", "udid", "UDID", "ipa",
    "kamohacks", "KamoHacks", "iosgods", "iOSGods", "appdb", "AppDB", "trollstore", "TrollStore",
    "sideload", "sideloading", "Sideloadly", "china", "China", "beijing", "shanghai", "shenzhen",
    "guangzhou", "telecom", "bank", "group", "corp", "co", "ltd", "inc"
]

LEET_1 = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})
LEET_2 = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"})


# ==============================================================================
# REPOSITORY CLONING, ARCHIVE EXTRACTION & INTEL HARVESTING
# ==============================================================================
def clone_and_prepare_repo(repo_url: str, dest_dir: str) -> list:
    print(f"[*] Cloning repository: {repo_url} ...")
    shutil.rmtree(dest_dir, ignore_errors=True)
    res = subprocess.run(
        ["git", "clone", "--depth", "1", repo_url, dest_dir],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        print(f"[!] Git clone warning/error: {res.stderr.strip()}")
        return []

    # Extract any nested .zip archives inside the repository
    extracted_count = 0
    for root, _, files in os.walk(dest_dir):
        for fn in files:
            if fn.lower().endswith(".zip"):
                zp = os.path.join(root, fn)
                try:
                    with zipfile.ZipFile(zp, "r") as zf:
                        zf.extractall(os.path.join(root, fn + "_extracted"))
                        extracted_count += 1
                except Exception:
                    pass
    if extracted_count:
        print(f"[+] Extracted {extracted_count} ZIP archive(s) inside repository.")

    # Harvest candidate passwords from text files (password.txt, README, etc.)
    harvested = []
    for root, _, files in os.walk(dest_dir):
        for fn in files:
            low = fn.lower()
            if low in ("password.txt", "pass.txt", "pwd.txt") or low.endswith(".txt"):
                fp = os.path.join(root, fn)
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            val = line.strip()
                            if 0 < len(val) <= 64 and val not in harvested:
                                harvested.append(val)
                except Exception:
                    pass

    print(f"[+] Harvested {len(harvested)} candidate password(s) from repository files: {harvested[:10]}")
    return harvested


def collect_p12_files(dirs: list) -> list:
    found = {}
    ish_abs = os.path.abspath(ISH_DIR)
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for root, _, files in os.walk(d):
            # Skip the target 'ish' directory so already-cracked files aren't re-scanned
            if os.path.abspath(root).startswith(ish_abs):
                continue
            for fn in files:
                if fn.lower().endswith(".p12"):
                    full = os.path.join(root, fn)
                    try:
                        key = (fn, os.path.getsize(full))
                        if key not in found:
                            found[key] = full
                    except OSError:
                        pass
    return sorted(found.values())


# ==============================================================================
# STREAMING MASSIVE PASSWORD GENERATOR (115M+ CANDIDATES)
# ==============================================================================
def password_stream(p12_path: str, repo_passwords: list, extra_wordlist: str = None):
    seen = set()

    def emit(w: str):
        if len(seen) > 1_500_000:
            seen.clear()
        if w not in seen:
            seen.add(w)
            return w
        return None

    # Stage 0: Sidecar password.txt located directly next to the .p12 file
    sidecar = os.path.join(os.path.dirname(p12_path), "password.txt")
    if os.path.isfile(sidecar):
        try:
            pw = open(sidecar, "r", encoding="utf-8", errors="ignore").read().strip()
            r = emit(pw)
            if r is not None:
                yield r
        except Exception:
            pass

    # Stage 1: All passwords harvested from the cloned repository
    for w in repo_passwords:
        r = emit(w)
        if r is not None:
            yield r

    # Stage 2: iOS / Enterprise certificate wordlist + Leetspeak mutations
    for w in IOS_WORDS:
        for v in (w, w.translate(LEET_1), w.translate(LEET_2)):
            r = emit(v)
            if r is not None:
                yield r

    # Stage 3: Smart mutations derived from the certificate filename & acronyms
    stem = os.path.splitext(os.path.basename(p12_path))[0]
    clean = "".join(c if c.isalnum() else " " for c in stem)
    parts = [p for p in clean.split() if p]
    acronym = "".join(p[0] for p in parts) if len(parts) > 1 else ""

    tokens = {
        stem,
        stem.lower(),
        stem.upper(),
        stem.capitalize(),
        "".join(parts),
        "".join(parts).lower(),
        "".join(parts).upper(),
    }
    if acronym:
        tokens.update({acronym, acronym.lower(), acronym.upper()})
    for p in parts:
        tokens.update({p, p.lower(), p.upper(), p.capitalize()})

    affixes = [
        "", "1", "12", "123", "1234", "12345", "123456",
        "01", "00", "88", "888", "666", "999",
        "!", "@", "#", "$", "_", ".",
        "@123", "!123", "#123", "_123",
        "@2024", "@2025", "@2026",
    ]
    affixes += [str(y) for y in range(2015, 2029)]

    for tok in tokens:
        for v in (tok, tok.translate(LEET_1), tok.translate(LEET_2)):
            for af in affixes:
                for cand in (f"{v}{af}", f"{af}{v}"):
                    r = emit(cand)
                    if r is not None:
                        yield r

    # Stage 4: External wordlist (e.g., rockyou.txt) if supplied
    if extra_wordlist and os.path.isfile(extra_wordlist):
        with open(extra_wordlist, "r", encoding="utf-8", errors="ignore") as wf:
            for line in wf:
                w = line.rstrip("\r\n")
                if w:
                    yield w

    # Stage 5: Two-word prefix + suffix combinations
    left = ["apple", "Apple", "cert", "Cert", "ios", "iOS", "p12", "pass", "Pass", "admin", "sign", "dev", "vip", "pro"]
    right = ["123", "1234", "12345", "123456", "2023", "2024", "2025", "2026", "@123", "!123", "000", "111", "888"]
    for l_part, r_part in itertools.product(left, right):
        yield f"{l_part}{r_part}"
        yield f"{l_part}_{r_part}"
        yield f"{l_part}@{r_part}"

    # Stage 6: Full Calendar Dates (1990 - 2030)
    for y in range(1990, 2031):
        yy = str(y)[2:]
        for m in range(1, 13):
            mm = f"{m:02d}"
            for d in range(1, 32):
                dd = f"{d:02d}"
                yield f"{y}{mm}{dd}"
                yield f"{dd}{mm}{y}"
                yield f"{mm}{dd}{y}"
                yield f"{yy}{mm}{dd}"

    # Stage 7: Alphabetic Brute-force (1 to 4 characters: a -> zzzz, A -> ZZZZ)
    for charset in (string.ascii_lowercase, string.ascii_uppercase):
        for length in range(1, 5):
            for tup in itertools.product(charset, repeat=length):
                yield "".join(tup)

    # Stage 8: Massive Numeric Brute-force (1 to 8 digits: 0 -> 99,999,999 = 111M+ passwords)
    for length in range(1, 9):
        for tup in itertools.product(string.digits, repeat=length):
            yield "".join(tup)


# ==============================================================================
# DECRYPTION & MULTI-PROCESS WORKER
# ==============================================================================
def try_decrypt(raw_bytes: bytes, pwd: str):
    pw_bytes = pwd.encode("utf-8") if pwd != "" else None
    try:
        return pkcs12.load_key_and_certificates(raw_bytes, pw_bytes)
    except Exception:
        if pwd == "":
            try:
                return pkcs12.load_key_and_certificates(raw_bytes, b"")
            except Exception:
                pass
        return None


def worker_task(args_tuple: tuple) -> tuple:
    p12_path, repo_passwords, extra_wordlist, max_tries = args_tuple
    name = os.path.basename(p12_path)

    try:
        with open(p12_path, "rb") as f:
            raw_bytes = f.read()
    except Exception as e:
        return (name, p12_path, None, 0, 0.0, "READ_ERROR", str(e))

    t0 = time.time()
    tries = 0
    now_utc = datetime.now(timezone.utc)

    for pwd in password_stream(p12_path, repo_passwords, extra_wordlist):
        tries += 1
        res = try_decrypt(raw_bytes, pwd)
        if res is not None:
            key, cert, add_certs = res
            safe_name = name.replace("/", "_")
            out_path = os.path.join(ISH_DIR, safe_name)

            # Prevent overwriting if two distinct certificates share the exact same filename
            if os.path.exists(out_path):
                parent_tag = os.path.basename(os.path.dirname(p12_path))[:15]
                out_path = os.path.join(ISH_DIR, f"{parent_tag}_{safe_name}")

            # Serialize as passwordless .p12 inside ~/ish (fallback to direct copy if legacy format)
            try:
                nopass_bytes = pkcs12.serialize_key_and_certificates(
                    safe_name.encode("utf-8"), key, cert, add_certs, NoEncryption()
                )
                with open(out_path, "wb") as out_f:
                    out_f.write(nopass_bytes)
            except Exception:
                shutil.copy2(p12_path, out_path)

            # Move semantics: remove original file from source directory after saving to ~/ish
            try:
                if os.path.abspath(p12_path) != os.path.abspath(out_path):
                    os.remove(p12_path)
            except Exception:
                pass

            status = "UNKNOWN"
            exp_str = "N/A"
            if cert is not None:
                exp_dt = (
                    cert.not_valid_after_utc
                    if hasattr(cert, "not_valid_after_utc")
                    else cert.not_valid_after.replace(tzinfo=timezone.utc)
                )
                exp_str = exp_dt.strftime("%Y-%m-%d")
                status = "VALID" if exp_dt > now_utc else "EXPIRED"

            elapsed = time.time() - t0
            return (name, out_path, pwd, tries, elapsed, status, exp_str)

        if tries % 250_000 == 0:
            rate = int(tries / max(time.time() - t0, 0.1))
            print(f"    [~] {name}: {tries:,} tested ({rate:,} pwd/s)...", flush=True)

        if max_tries and tries >= max_tries:
            break

    return (name, p12_path, None, tries, time.time() - t0, "NOT_FOUND", "-")


# ==============================================================================
# MAIN ENTRY POINT
# ==============================================================================
def main():
    parser = argparse.ArgumentParser(description="Mega P12 Cracker & Auto-Mover to ~/ish")
    parser.add_argument("--repo", default=REPO_URL, help="GitHub repository URL to clone and scan")
    parser.add_argument("--no-clone", action="store_true", help="Skip cloning and only scan existing folders")
    parser.add_argument("--dir", action="append", default=None, help="Additional directory to scan for .p12 files")
    parser.add_argument("--wordlist", default=None, help="Optional path to external wordlist (e.g. rockyou.txt)")
    parser.add_argument("--max", type=int, default=2_000_000, help="Max candidates per cert (0 = unlimited ~115M+)")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4, help="Number of parallel CPU processes")
    args = parser.parse_args()

    os.makedirs(ISH_DIR, exist_ok=True)

    repo_passwords = []
    if not args.no_clone and args.repo:
        repo_passwords = clone_and_prepare_repo(args.repo, TMP_REPO)

    scan_dirs = list(DEFAULT_SCAN_DIRS)
    if args.dir:
        scan_dirs.extend(args.dir)

    p12_files = collect_p12_files(scan_dirs)
    if not p12_files:
        print(f"[!] No .p12 files found in: {scan_dirs}")
        return

    limit_lbl = "UNLIMITED (115M+)" if args.max == 0 else f"{args.max:,}"
    print(f"\n[*] Found {len(p12_files)} unique .p12 certificate(s).")
    print(f"[*] Cracked passwordless certs will move to: {ISH_DIR}")
    print(f"[*] Engine: Multi-Process ({args.workers} cores) | Limit/cert: {limit_lbl}\n")

    tasks = [(f, repo_passwords, args.wordlist, args.max) for f in p12_files]
    results = []

    with open(REPORT_FILE, "a", encoding="utf-8") as report:
        report.write(f"\n=== P12 AUDIT & CRACK RUN ({datetime.now().strftime('%Y-%m-%d %H:%M:%S')}) ===\n")
        with ProcessPoolExecutor(max_workers=args.workers) as pool:
            futs = {pool.submit(worker_task, t): t[0] for t in tasks}
            for fut in as_completed(futs):
                name, saved_path, pwd, tries, elapsed, status, exp_str = fut.result()
                results.append((name, saved_path, pwd, tries, elapsed, status, exp_str))
                if pwd is not None:
                    disp = "<EMPTY>" if pwd == "" else pwd
                    msg = f"[+] MOVED TO ISH [{status} | Exp: {exp_str}]: {name} => Pass: {disp} ({tries:,} tries in {elapsed:.1f}s)"
                    print(msg, flush=True)
                    report.write(msg + f" -> {saved_path}\n")
                    report.flush()
                else:
                    msg = f"[-] FAILED: {name} (exhausted {tries:,} passwords in {elapsed:.1f}s)"
                    print(msg, flush=True)
                    report.write(msg + "\n")
                    report.flush()

    cracked_count = sum(1 for r in results if r[2] is not None)
    print("\n" + "=" * 95)
    print(f"SUMMARY: Cracked & moved {cracked_count}/{len(results)} certificates to {ISH_DIR}")
    print("=" * 95)
    for name, saved_path, pwd, tries, elapsed, status, exp_str in sorted(results):
        disp = ("<EMPTY>" if pwd == "" else pwd) if pwd is not None else "NOT FOUND"
        print(f"{name[:40]:<40} | {disp:<16} | {status:<9} | {exp_str}")
    print("=" * 95)
    print(f"[*] Full log saved at: {REPORT_FILE}")


if __name__ == "__main__":
    main()
