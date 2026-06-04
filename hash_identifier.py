#!/usr/bin/env python3
"""
Hash Identifier & Cracker - Cryptographic Analysis Tool
Author: Joseph Almendarez | github.com/XFactoeJoe
Skills: Python · Cryptography · Password Security · CTF · Forensics
MITRE ATT&CK: T1110.002 - Password Cracking | T1552 - Unsecured Credentials
"""

import hashlib
import re
import sys
import argparse
import os
from pathlib import Path
from datetime import datetime


BOLD  = "\033[1m"
RESET = "\033[0m"
GREEN = "\033[32m"
RED   = "\033[91m"
CYAN  = "\033[36m"
YELLOW = "\033[33m"

# ── Hash signatures (regex, name, bits, crackable) ──────────────────────────
HASH_SIGNATURES = [
    (r"^[a-f0-9]{32}$",   "MD5",         128,  True,  "Fast to crack — widely used, not recommended"),
    (r"^[a-f0-9]{40}$",   "SHA-1",       160,  True,  "Deprecated — vulnerable to collision attacks"),
    (r"^[a-f0-9]{56}$",   "SHA-224",     224,  True,  "Uncommon — stronger than SHA-1"),
    (r"^[a-f0-9]{64}$",   "SHA-256",     256,  True,  "Strong — widely used, slow to crack"),
    (r"^[a-f0-9]{96}$",   "SHA-384",     384,  False, "Very strong — rarely crackable"),
    (r"^[a-f0-9]{128}$",  "SHA-512",     512,  False, "Very strong — rarely crackable"),
    (r"^\$2[aby]\$\d{2}\$.{53}$", "bcrypt", 0, False, "Very strong — designed to be slow"),
    (r"^\$argon2",         "Argon2",      0,    False, "Best practice — memory-hard algorithm"),
    (r"^\$1\$",            "MD5-crypt",   0,    True,  "Weak — Linux legacy, crackable"),
    (r"^\$5\$",            "SHA-256-crypt",0,   True,  "Moderate — Linux shadow password"),
    (r"^\$6\$",            "SHA-512-crypt",0,   False, "Strong — Linux shadow password"),
    (r"^[a-f0-9]{8}$",    "CRC32",       32,   True,  "Checksum only — trivially crackable"),
    (r"^[a-f0-9]{16}$",   "MD5 (half) / MySQL323", 64, True, "Very weak — MySQL old password hash"),
    (r"^[a-zA-Z0-9+/]{43}=$", "SHA-256 (base64)", 256, True, "SHA-256 in base64 encoding"),
    (r"^\*[A-F0-9]{40}$", "MySQL4.1+",   160,  True,  "MySQL password hash"),
    (r"^[a-f0-9]{32}:[a-f0-9]{32}$", "MD5:Salt", 128, True, "Salted MD5"),
    (r"^sha1\$",           "Django SHA-1", 0,   True,  "Django legacy — upgrade to bcrypt"),
    (r"^pbkdf2_sha256\$",  "PBKDF2",     256,  False, "Strong — Django default, key-stretching"),
    (r"^[a-zA-Z0-9./]{13}$", "DES-crypt", 56,  True,  "Very weak — legacy Unix password"),
    (r"^[A-Z2-7]+=*$",    "SHA-1 (base32)", 160, True, "SHA-1 in base32 encoding"),
]

# Algorithms for cracking (hashlib names)
CRACK_ALGOS = {
    "MD5":       hashlib.md5,
    "SHA-1":     hashlib.sha1,
    "SHA-224":   hashlib.sha224,
    "SHA-256":   hashlib.sha256,
    "SHA-384":   hashlib.sha384,
    "SHA-512":   hashlib.sha512,
}

# Built-in small wordlist for quick demo (augmented by user wordlist)
BUILTIN_WORDLIST = [
    "password", "123456", "password123", "admin", "letmein", "welcome",
    "monkey", "dragon", "master", "sunshine", "princess", "shadow",
    "superman", "michael", "football", "qwerty", "abc123", "iloveyou",
    "1234567890", "login", "passw0rd", "p@ssword", "p@ssw0rd", "root",
    "toor", "test", "guest", "secret", "pass", "hello", "hello123",
    "changeme", "default", "service", "temp", "user", "administrator",
]


def color(text, c, no_color=False):
    return text if no_color else f"{c}{text}{RESET}"


def identify_hash(h: str) -> list[dict]:
    h = h.strip()
    matches = []
    for pattern, name, bits, crackable, note in HASH_SIGNATURES:
        if re.match(pattern, h, re.IGNORECASE):
            matches.append({
                "name": name,
                "bits": bits,
                "crackable": crackable,
                "note": note,
            })
    return matches


def crack_hash(target: str, algo_name: str, wordlist: list[str], no_color=False) -> str | None:
    algo_func = CRACK_ALGOS.get(algo_name)
    if not algo_func:
        return None

    target = target.strip().lower()
    tried = 0
    start = datetime.now()

    print(f"\n  Cracking {algo_name} hash with {len(wordlist):,} words...")

    for word in wordlist:
        tried += 1
        h = algo_func(word.encode()).hexdigest()
        if h == target:
            elapsed = (datetime.now() - start).total_seconds()
            print(f"  {color('CRACKED', GREEN, no_color)} → {color(word, BOLD, no_color)}  "
                  f"(tried {tried:,} words in {elapsed:.3f}s)")
            return word
        # Also try common variations
        for variant in [word.capitalize(), word.upper(), word + "1", word + "!", word + "123"]:
            tried += 1
            h = algo_func(variant.encode()).hexdigest()
            if h == target:
                elapsed = (datetime.now() - start).total_seconds()
                print(f"  {color('CRACKED', GREEN, no_color)} → {color(variant, BOLD, no_color)}  "
                      f"(tried {tried:,} words in {elapsed:.3f}s)")
                return variant

    elapsed = (datetime.now() - start).total_seconds()
    print(f"  {color('NOT FOUND', RED, no_color)} — tried {tried:,} words in {elapsed:.3f}s  "
          f"(use a larger wordlist with -w)")
    return None


def generate_hash(text: str, no_color: bool):
    print(f"\n  {BOLD}Hash Generation — \"{text}\"{RESET}")
    print(f"  {'─' * 55}")
    for algo in ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"]:
        h = hashlib.new(algo, text.encode()).hexdigest()
        print(f"  {algo.upper():<12} {h}")
    print()


def print_header(no_color=False):
    print(f"\n{BOLD}{'=' * 62}{RESET}")
    print(f"{BOLD}  HASH IDENTIFIER — Joseph Almendarez | github.com/XFactoeJoe{RESET}")
    print(f"{'=' * 62}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Hash Identifier & Cracker — Cryptographic Analysis Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Identify a hash
  python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99

  # Identify and crack with built-in wordlist
  python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99 --crack

  # Crack with custom wordlist (e.g. rockyou.txt)
  python hash_identifier.py -i <hash> --crack -w /path/to/rockyou.txt

  # Identify multiple hashes from a file
  python hash_identifier.py --file hashes.txt

  # Generate hashes for a string
  python hash_identifier.py --generate "hello world"
        """
    )
    parser.add_argument("-i", "--identify", metavar="HASH", help="Hash to identify")
    parser.add_argument("--crack", action="store_true", help="Attempt to crack after identifying")
    parser.add_argument("-w", "--wordlist", metavar="FILE", help="Path to wordlist file (e.g. rockyou.txt)")
    parser.add_argument("--file", metavar="FILE", help="File containing one hash per line")
    parser.add_argument("--generate", metavar="TEXT", help="Generate hashes for a plaintext string")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    args = parser.parse_args()

    nc = args.no_color
    print_header(nc)

    if not any([args.identify, args.file, args.generate]):
        parser.print_help()
        sys.exit(0)

    # ── Generate mode ────────────────────────────────────────────
    if args.generate:
        generate_hash(args.generate, nc)
        return

    # ── Load wordlist ────────────────────────────────────────────
    wordlist = list(BUILTIN_WORDLIST)
    if args.wordlist:
        wpath = Path(args.wordlist)
        if not wpath.exists():
            print(f"  [ERROR] Wordlist not found: {wpath}")
        else:
            with open(wpath, "r", errors="ignore") as f:
                wordlist = [line.strip() for line in f if line.strip()]
            print(f"  Loaded wordlist: {wpath.name} ({len(wordlist):,} words)")

    # ── Collect hashes ───────────────────────────────────────────
    hashes = []
    if args.identify:
        hashes.append(args.identify.strip())
    if args.file:
        fpath = Path(args.file)
        if not fpath.exists():
            print(f"  [ERROR] File not found: {fpath}")
            sys.exit(1)
        with open(fpath) as f:
            hashes = [line.strip() for line in f if line.strip()]
        print(f"  Loaded {len(hashes)} hash(es) from {fpath.name}\n")

    # ── Identify & optionally crack ──────────────────────────────
    for h in hashes:
        print(f"  Hash   : {color(h, CYAN, nc)}")
        print(f"  Length : {len(h)} chars")

        matches = identify_hash(h)
        if not matches:
            print(f"  Type   : {color('Unknown / custom format', YELLOW, nc)}\n")
            continue

        for m in matches:
            strength = color("STRONG", GREEN, nc) if not m["crackable"] else color("WEAK/CRACKABLE", RED, nc)
            bits_str = f"{m['bits']}-bit" if m["bits"] else ""
            print(f"  Type   : {color(m['name'], BOLD, nc)} {bits_str}  [{strength}]")
            print(f"  Note   : {m['note']}")

        print(f"  MITRE  : T1110.002 — Password Cracking")

        if args.crack:
            crackable_algos = [m["name"] for m in matches if m["crackable"] and m["name"] in CRACK_ALGOS]
            if crackable_algos:
                crack_hash(h, crackable_algos[0], wordlist, nc)
            else:
                print(f"  {color('Hash type not directly crackable with this tool', YELLOW, nc)}")
                print(f"  Tip: Use hashcat or john for bcrypt/PBKDF2/Argon2")
        print()


if __name__ == "__main__":
    main()
