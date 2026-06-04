# Hash Identifier & Cracker

A Python tool for identifying cryptographic hash types and performing dictionary-based password cracking. Supports 20+ hash formats, generates hashes, and maps findings to MITRE ATT&CK — useful for CTF challenges, forensic analysis, and security assessments.

**MITRE ATT&CK:** T1110.002 — Password Cracking · T1552 — Unsecured Credentials

---

## Features

- Identifies 20+ hash types: MD5, SHA-1/224/256/384/512, bcrypt, Argon2, PBKDF2, MySQL, DES-crypt, Django, and more
- Cracking via dictionary attack (built-in wordlist + custom wordlist support)
- Automatic word variations: capitalized, uppercase, common suffixes (`1`, `!`, `123`)
- Compatible with rockyou.txt and any newline-separated wordlist
- Batch mode: analyze a file of multiple hashes at once
- Hash generation for any plaintext (all common algorithms)
- Strength assessment and security notes per hash type
- Color-coded output

---

## Usage

```bash
# Identify a hash
python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99

# Identify and crack (built-in wordlist)
python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99 --crack

# Crack with rockyou.txt
python hash_identifier.py -i <hash> --crack -w /path/to/rockyou.txt

# Analyze multiple hashes from a file
python hash_identifier.py --file hashes.txt --crack -w rockyou.txt

# Generate all hash types for a string
python hash_identifier.py --generate "hello world"
```

### Options

| Flag | Description |
|------|-------------|
| `-i HASH` | Hash string to identify |
| `--crack` | Attempt dictionary crack after identifying |
| `-w FILE` | Custom wordlist file (e.g. rockyou.txt) |
| `--file FILE` | File with one hash per line |
| `--generate TEXT` | Generate hashes for a plaintext string |
| `--no-color` | Disable colored output |

---

## Example Output

```
==============================================================
  HASH IDENTIFIER — Joseph Almendarez | github.com/XFactoeJoe
==============================================================

  Hash   : 5f4dcc3b5aa765d61d8327deb882cf99
  Length : 32 chars
  Type   : MD5 128-bit  [WEAK/CRACKABLE]
  Note   : Fast to crack — widely used, not recommended
  MITRE  : T1110.002 — Password Cracking

  Cracking MD5 hash with 30 words...
  CRACKED → password  (tried 1 words in 0.001s)
```

```
  Hash Generation — "hello world"
  ───────────────────────────────────────────────────────
  MD5          5eb63bbbe01eeed093cb22bb8f5acdc3
  SHA1         2aae6c69ce2b4ffd9f84d2d7db8e3b8e4b1c5e9
  SHA256       b94d27b9934d3e08a52e52d7da7dabfac484efe04294e576...
  SHA512       309ecc489c12d6eb4cc40f50c902f2b4d0ed77ee511a7c7a...
```

---

## Supported Hash Types

| Hash | Bits | Crackable | Notes |
|------|------|-----------|-------|
| MD5 | 128 | Yes | Fast — not recommended |
| SHA-1 | 160 | Yes | Deprecated |
| SHA-256 | 256 | Yes | Widely used |
| SHA-512 | 512 | No | Very strong |
| bcrypt | — | No | Designed to be slow |
| Argon2 | — | No | Best practice |
| PBKDF2 | 256 | No | Django default |
| MySQL4.1+ | 160 | Yes | `*HASH` format |
| DES-crypt | 56 | Yes | Legacy Unix |

---

## Legal Notice

Only crack hashes you own or have explicit authorization to test. This tool is for security education, CTF competitions, and authorized assessments only.

---

## Author

**Joseph Almendarez** — Cybersecurity Analyst  
[LinkedIn](https://linkedin.com/in/joseph-a-2b423322a) · [GitHub](https://github.com/XFactoeJoe)  
IBM Cybersecurity Analyst Professional | Google Cybersecurity | Python Automation
