# ADR 0002: Per-record envelope encryption with keys kept apart from data

**Status:** accepted

**Decision.** Each record gets a fresh random data key (AES-256-GCM). The data key is wrapped for
a long-lived classification key. Private keys live in a separate store, locked with a passphrase
(scrypt). The ingest side holds public keys only.

**Why.** A stolen data folder is useless alone. A compromised ingest worker cannot decrypt.
One leaked data key exposes one record, not everything. Destroying a class key destroys all its
data and backups (crypto-shredding).

**Trade-offs.** Key management becomes the critical task: lose the keys or passphrase and the
data is gone. In production, hold private keys in a KMS or HSM. Key rotation is by new key id
(`hr-v2`) with re-wrapping; rotation tooling is future work.
