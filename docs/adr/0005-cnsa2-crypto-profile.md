# ADR 0005: A CNSA 2.0 crypto profile (ML-KEM-1024, HKDF-SHA-384)

**Status:** accepted

**Context.** The NSA's CNSA 2.0 suite, aimed at national-security systems, calls for ML-KEM-1024
(not 768), AES-256 and SHA-384 or stronger. A reference project that wants to show
high-assurance design should be able to run those parameters, while data written earlier must
stay readable.

**Decision.** Two named profiles, recorded in every key file and every envelope:

| Profile | Key agreement | KDF | Data cipher |
|---|---|---|---|
| `standard` | X25519 + ML-KEM-768 | HKDF-SHA-256 | AES-256-GCM |
| `cnsa2` (default for new keys) | X25519 + ML-KEM-1024 | HKDF-SHA-384 | AES-256-GCM |

Decryption requires the envelope's profile to equal the key's profile, so an edited header cannot
downgrade an envelope. Existing `standard` keys and data keep working; `vault init --profile
standard` or `VAULT_CRYPTO_PROFILE=standard` opts out. Keys of both profiles can sit side by side.

**Trade-offs.** ML-KEM-1024 keys and ciphertexts are larger and slower, which matters little for
wrapping one key per record. The X25519 half is still used, so this is a hybrid, not the
pure-PQ configuration CNSA 2.0 itself describes; the hybrid is a deliberate extra hedge.

**Not claimed.** Using these parameters is not CNSA 2.0 compliance or FIPS validation. The
ML-KEM code is still pure Python and unaudited, and compliance needs validated modules.

**Re-wrapping.** Moving old records to the new profile is future work (key rotation).
