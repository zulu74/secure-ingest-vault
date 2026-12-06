# Threat model

Scope: HR and finance files (payroll, ledgers) arriving from staff or systems, on their way into
a main application. Method: assets, attackers, then what each control stops and what remains.

## Assets
1. Confidentiality of staff personal data (ID numbers, pay) and finance records.
2. Integrity of that data: what arrives is what is stored.
3. Availability of a clean backup.
4. The main system, which must not receive hostile files.
5. The audit trail.

## Attackers considered
* **A. External attacker who steals storage** (disk, backup, snapshot, copied folder).
* **B. Attacker with code execution in the ingest worker** (for example through a malicious file).
* **C. Attacker with a stolen account for the decrypt gate.**
* **D. Malicious or careless insider** who submits files or reviews them.
* **E. Future attacker with a quantum computer** who stored ciphertext earlier
  ("harvest now, decrypt later").

## Threats and controls

| # | Threat | Control | Residual risk |
|---|---|---|---|
| 1 | Stolen storage is readable (A) | Every stored record is AES-256-GCM encrypted with its own key; the wrapping keys live in a separate store, protected by a scrypt-derived passphrase | If keys **and** passphrase are stolen, data is readable. Use an HSM/KMS in production |
| 2 | Hostile file reaches the main system | Quarantine, content-based type check, signature scan (fail closed), archive/PDF active-content checks, CSV schema and formula-injection checks | Novel or obfuscated malware passes a signature scan. A detonation sandbox is the next step |
| 3 | Compromised ingest worker steals data (B) | It holds public keys only: it can encrypt, never decrypt. No network. Read-only filesystem. Plaintext lives in RAM and is deleted after each file | It sees plaintext of the file being processed; it can also forge audit entries (it holds the MAC key) |
| 4 | Stolen gate account exports everything (C) | One record per call, per-person grants, required purpose, token-bucket rate limit with alerts, full audit | A patient attacker can still read a few records per minute until noticed |
| 5 | Intruder explores the data (C) | Decoy records, stored like real ones; any read triggers an alert | Only catches intruders who touch decoys |
| 6 | Insider approves their own risky file (D) | Held files need a different person to release; blocking checks re-run on release | Two colluding insiders |
| 7 | Audit log is rewritten to hide activity | HMAC chain: edits, deletions and reordering are detected without the key being forgeable | Truncating the *end* of the log is only detected against an externally stored head; whoever holds the MAC key can rewrite history |
| 8 | Ciphertext moved or replayed between records | Record id, key id and purpose are authenticated data in each envelope | None known |
| 9 | Data harvested today, decrypted by a quantum computer (E) | Hybrid key wrap: X25519 **and** ML-KEM (1024 by default, 768 for older keys); both must be broken | Pure-Python ML-KEM is not constant-time and unaudited. Swap in a vetted library |
| 10 | Ransomware destroys data and backups | Backups are create-only (mode 0400), encrypted under a separate key | A root-level attacker can still delete files. Use object-lock storage in production |
| 11 | Deleted employee data lingers in backups | Crypto-shredding: destroy the class key and its backup key and every copy is unreadable | Needs the keys to be the only route to the data; copies of plaintext elsewhere are out of scope |
| 12 | Personal data leaks into logs | Findings and audit entries hold codes, counts and hashes only; tests assert this | A future change could break it, which is why a test guards it |
| 13 | Stolen credentials or an unlocked, unattended screen used to read data (C) | Sessions end after 2 min idle; reads need a verification under 60 s old; lockout with backoff; roles; audited | Passkey sign-in (fingerprint or face on the device) is built for the web page only; the CLI still trusts names. Malware on an active, verified session is still in. Synced passkeys depend on the user's cloud account |

## Not covered (stated plainly)
* Compromise of the host OS or container runtime (a kernel exploit defeats container isolation).
* Python cannot reliably wipe secrets from memory, and file overwriting is best effort on SSDs.
* Side-channel attacks on the pure-Python ML-KEM code.
* Denial of service by flooding the ingest queue.
* Verifying people on the command line. The web page uses passkeys; the CLI still trusts the
  names it is given. No biometric data is ever collected or stored by the vault: the device does
  the check and returns a signed proof.
* Legal compliance (POPIA, PCI DSS). The design supports those goals; it is not a certification.

## Assumptions
The passphrase is held by people or a secret manager, never stored beside the keys. The
quarantine folder is on memory-backed storage. Clocks are roughly right.
