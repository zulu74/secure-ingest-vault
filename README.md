# Secure Ingest Vault

**Quarantine, inspect, back up and encrypt sensitive staff data (HR, finance) before it reaches
your main system, so that a break-in finds scrambled data and sets off alarms.**

[![CI](https://github.com/zulu74/secure-ingest-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/zulu74/secure-ingest-vault/actions/workflows/ci.yml)

## The problem

Payroll files, ledgers and HR exports are high-value targets, and they arrive from many places.
A single bad file can carry malware or a spreadsheet-formula attack into a trusted system, and
a single stolen disk can expose every employee's ID number and salary. This project is a
reference design for handling that data the way a security-minded company would.

## What it does

```
file --> QUARANTINE --> INSPECT --+--> rejected  (sealed sample, plaintext wiped)
        (RAM only)                +--> held      (a second person must release it)
                                  +--> BACKUP (write-once) --> PROMOTED (encrypted) --> decrypt gate
```

* **Quarantine first.** Files wait in memory-backed storage and are inspected before anything
  else happens. Plaintext is wiped in every outcome.
* **Inspect.** Real file type (not the extension), antivirus signatures (optional ClamAV, fails
  closed), macros and embedded objects, zip bombs, PDF scripts, CSV schema, spreadsheet formula
  injection, ID and payment-card numbers in the wrong place, and unusual file sizes.
* **Back up before promoting.** An encrypted, create-only copy is written first. If it fails,
  nothing is promoted.
* **Encrypt so a break-in finds nothing.** Every record has its own key; the keys live apart from
  the data; the ingest worker holds public keys only, so even a fully compromised worker cannot
  decrypt anything.
* **Post-quantum ready.** Key wrapping combines X25519 with ML-KEM (NIST FIPS 203), so data
  stolen today stays safe against "harvest now, decrypt later". New keys use the CNSA 2.0
  parameters (ML-KEM-1024, SHA-384); older ML-KEM-768 keys and data still work.
* **Sign in with your fingerprint or face, and it locks itself.** Passkeys (WebAuthn): the
  fingerprint check happens on your device and the vault only ever sees a signed proof. Idle
  timeout, absolute limit, a fresh touch before each read, lockout with backoff and role checks,
  all audited. Try it locally with `vault web` (see below).
* **Lock the door behind the intruder.** Containers have no route out. The one door to
  plaintext reads one record per call, needs a grant and a purpose, is rate-limited, and sounds an
  alarm when anyone touches a decoy record.
* **Prove what happened.** A tamper-evident, HMAC-chained audit log.
* **Crypto-shredding.** Destroy a key and everything under it, backups included, is gone for good.

## See it work (60 seconds)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
vault demo        # runs a full attack scenario and checks its own claims
pytest            # 186 tests, about 98% coverage
```

The demo ingests good and bad files, then simulates a breach in stages. A short extract of its output:

```
== 2. Good and bad files arrive
  PASS  a clean payroll file is backed up, then promoted
  PASS  a malware test file is rejected
  PASS  a spreadsheet formula-injection attempt is rejected
  PASS  a file 10x bigger than usual is held for review
== 4. BREACH: an attacker copies the whole data directory
  PASS  no employee name appears anywhere in the stolen files
  PASS  no ID number appears anywhere either
== 5. BREACH: the attacker also steals the key directory, but not the passphrase
  PASS  private keys stay locked without the passphrase
== 6. BREACH: the attacker gets a foothold on the app and tries to read everything
  PASS  reading the decoy record raises an alert
  PASS  bulk reading is rate-limited and alerts
== 7. The audit trail
  PASS  editing one entry is detected
== 8. Crypto-shredding: destroy the HR key
  PASS  HR records are now permanently unreadable
```

## Use it

```bash
export VAULT_PASSPHRASE='choose a long passphrase and keep it out of the repo'
vault init                                   # creates keys (apart from data) and secrets
vault ingest samples/payroll_good.csv --policy hr_payroll --submitter alice
vault list
vault verify-audit
```

### Passkey sign-in page (local)

```bash
pip install -e ".[passkeys]"
echo '{"users": {"alice": {"roles": ["reader"], "classes": ["hr"]}}}' > directory.json
vault web --enrol alice        # prints a one-time code, serves http://localhost:8443
```

Open the address in Chrome or Edge on the same computer, register the device with the code
(Windows Hello asks for your fingerprint), then sign in. Reading a record asks for a fresh
touch if your last one is over 60 seconds old, and the session ends after 2 idle minutes.
It binds to 127.0.0.1 only; put TLS in front of it before exposing it anywhere.

Policies (`policies/*.json`) describe what each kind of file may contain: allowed types, size
limit, exact columns and value types, and where ID numbers are permitted.

Container deployment (three isolated roles: ingest, gate, optional antivirus) is described in
[`docker-compose.yml`](docker-compose.yml). Keys created on the host must be owned by the
container user before use: `sudo chown -R 10001:10001 keys`.

## Read this next

| Document | What it covers |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | diagram, who holds which key, lifecycle, container hardening |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | attackers, threats, controls, residual risk, what is **not** covered |
| [`docs/adr/`](docs/adr) | the key design decisions and their trade-offs |

## Honest status and limits

* **Not audited, not for real personal data as it stands.** Two things to replace for production:
  the pure-Python ML-KEM (correct, but not constant-time) with a vetted library, and the
  passphrase-protected key files with a KMS or HSM.
* **Antivirus is signature-based.** New malware needs a detonation sandbox on top.
* **Passkey login is tested with a software authenticator, not yet with real hardware in CI.**
  The WebAuthn checks (origin binding, single-use challenges, required user verification,
  clone detection) are covered by tests that simulate a device. A real fingerprint check
  happens only when you run `vault web` yourself.
* **Only the web page is authenticated.** The command-line commands (`ingest`, `release`,
  `read`, `shred`) still take `submitter`, `reviewer` and `principal` names on trust.
* **Passkeys prove a person is at their own device, not that the device is clean.** Malware on a
  signed-in computer can ride an active session, which is why sessions are short.
* **CNSA 2.0 parameters are not CNSA 2.0 compliance.** The code is unaudited pure Python.
* **What was exercised during development:** the Python code, all 186 tests and the breach demo
  (Python 3.13). The container image build and the compose run are validated by CI (build, scan,
  `docker compose config`) but were not run end to end during development. Treat the compose file as a
  reviewed reference configuration until you have run it.
* Sample ID numbers in the tests and demo are generated and fictional.

## How this was built

This project was built with an AI assistant (Claude) as a pair-programmer, and I used it the way
I would use a fast junior engineer who can be confidently wrong: it drafts, and I verify.

* **Direction was mine:** quarantine before anything reaches the main server, an isolated place
  where staff data is checked and backed up first, data that is unreadable even after a break-in,
  and a post-quantum angle. The assistant proposed the concrete design, and the commits it wrote
  carry a `Co-Authored-By` trailer.
* **Verification is automatic:** the demo checks its own claims, 186 tests cover the security
  behaviour (including attacks such as swapped ciphertext, tampered logs and zip bombs), and CI
  runs lint, tests with a coverage gate, bandit, pip-audit, gitleaks and a Trivy image scan on
  every change, with all GitHub Actions pinned to commit SHAs.
* **Things the checks caught while building it:** a demo step that claimed to tamper with the
  audit log but changed nothing (the demo's own checks exposed it); a compose variable that would
  have blocked running any single service (Compose substitutes variables for the whole file); and
  a sample ID that might belong to a real person, replaced with generated ones.

## Roadmap

keys unlocked by a hardware authenticator (WebAuthn PRF); per-record key rotation and re-wrapping to the newest profile; S3 Object Lock and KMS backends behind the same
interfaces; a detonation sandbox; identity-provider integration; external anchoring of the audit
log head.

## License

MIT. See [`LICENSE`](LICENSE).
