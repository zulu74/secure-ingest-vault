# Architecture

## The idea in one picture

Nothing reaches the main system until it has been inspected, backed up and encrypted. The
people and processes that can *write* data are different from the ones that can *read* it.

```mermaid
flowchart LR
    S([Submitter]) -->|file| Q

    subgraph W["Ingest worker  (public keys only, no internet, read-only filesystem)"]
        Q["Quarantine<br/>(plaintext, RAM only)"] --> I{"Inspectors"}
    end

    I -- "BLOCK finding" --> F["Forensics copy<br/>(sealed, key: forensics)"]
    I -- "WARN finding" --> H["Hold<br/>(sealed, key: hold)"]
    H -- "second person releases" --> B
    I -- "clean" --> B["Backup<br/>(write-once, key: class-backup)"]
    B --> P["Promoted record<br/>(sealed, key: class)"]

    subgraph G["Decrypt gate  (private keys, no network, data mounted read-only)"]
        D["One record per call<br/>grant + purpose + rate limit"]
    end
    P --> D --> M([Main system / authorised person])

    A[("Audit log<br/>HMAC chain")]
    W -.-> A
    G -.-> A
```

## Trust zones and who holds what

| Component | Holds | Can encrypt | Can decrypt | Network |
|---|---|---|---|---|
| Ingest worker | public keys, audit MAC key | yes | **no** | none (internal network) |
| Review worker (release) | private `hold` key | yes | held files only | none |
| Decrypt gate | private class keys | yes | live records, one at a time | none |
| Attacker with the data folder | ciphertext | n/a | **no** | n/a |
| Attacker with data and key folders | ciphertext, locked keys | n/a | **no** (needs passphrase) | n/a |

Key classes: one live key and one backup key per classification (`hr-v1`, `hr-backup-v1`, ...),
plus shared `hold-v1` and `forensics-v1`. Separate backup keys mean restoring a backup is a
separate privilege, and shredding a classification's keys also shreds its backups.

## Record lifecycle

1. **submit**: the file lands in `quarantine/` (a tmpfs mount in the container, so plaintext never
   touches disk). Hash, size and submitter are audited.
2. **inspect**: size, real file type, antivirus signature (optional ClamAV), archive and PDF
   active content, CSV schema, spreadsheet-formula injection, ID and card numbers, size anomaly.
3. **decide**: any BLOCK finding rejects; any WARN holds; otherwise promote.
4. **promote**: write the encrypted backup first (create-only, mode 0400), then the live copy.
   If the backup fails, nothing is promoted and the plaintext is wiped.
5. **cleanup**: the plaintext is overwritten and deleted in every outcome, including errors.

## Design principles

* **Fail closed.** If the antivirus daemon is down, the file is blocked, not accepted.
* **Separation of duties.** Writers cannot read; the reader cannot change stored data; the
  submitter cannot approve their own held file.
* **Never log content.** Findings and audit entries carry codes, counts and hashes only.
* **Everything is bound to context.** The record id, key id and purpose are authenticated data
  in every envelope, so ciphertext cannot be moved between records or reused for another purpose.
* **Boring, standard cryptography.** AES-256-GCM, X25519, ML-KEM-768 or 1024 (FIPS 203), HKDF-SHA-256 or 384,
  scrypt, HMAC-SHA-256. No home-made primitives.

## Container hardening (docker-compose.yml)

| Setting | Why |
|---|---|
| `network_mode: none` / `internal: true` | an intruder has no route to send data out |
| `read_only: true` | the container's filesystem cannot be modified |
| `cap_drop: [ALL]`, `no-new-privileges` | no kernel capabilities, no privilege escalation |
| non-root user `10001` | a breakout starts with no special rights |
| `tmpfs` quarantine, `noexec` | plaintext only in RAM; nothing dropped there can run |
| `vault-data:ro` on the gate | the reader cannot tamper with stored records |
| separate audit volume | evidence is kept apart from the data it describes |
| `pids_limit`, `mem_limit` | limits a runaway or hostile process |

Compose substitutes variables for every service even when you run only one, so each variable has a
default. A required one would break the other services (the same trap as a missing
`NEXUS_JWT_SECRET` in a CI teardown step).

## Identity and sessions

```
person --(passkey: fingerprint/face on device)--> AuthResult --> SessionManager --> SecureOps --> gate / pipeline / keys
                                                         idle + absolute      role check
                                                         step-up, lockout
```

`SecureOps` is the one door for `read`, `release` and `shred`. It checks the session, a recent
verification and the role, then hands over to the existing components with the identity the
session proves. See [ADR 0006](adr/0006-sessions-and-step-up.md) and [ADR 0007](adr/0007-passkeys-webauthn.md). `vault web` serves the sign-in page; the command-line tools do not use it yet.

## Honest scope

This is a reference implementation for one host. In production the same shape maps onto cloud
services: KMS or an HSM for private keys, S3 Object Lock for write-once backups, a hardware-backed
or external append-only service for audit anchoring, and a real malware engine or detonation
sandbox. See `THREAT_MODEL.md` for what is and is not covered.
