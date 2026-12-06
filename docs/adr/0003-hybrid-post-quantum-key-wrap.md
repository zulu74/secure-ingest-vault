# ADR 0003: Hybrid X25519 + ML-KEM-768 key wrap

**Status:** accepted (extended by [ADR 0005](0005-cnsa2-crypto-profile.md), which adds a stronger profile)

**Context.** Encrypted data stolen today can be stored and decrypted later if elliptic-curve
cryptography is broken by a future quantum computer.

**Decision.** Wrap data keys with a KEK derived from both an X25519 exchange and an ML-KEM-768
encapsulation (NIST FIPS 203). The shared secrets, ciphertexts and public keys all go into
HKDF-SHA-256. An attacker must break both.

**Why hybrid.** ML-KEM is new, so the classical algorithm hedges against a flaw in it; X25519 alone
is exposed to quantum attack, so ML-KEM hedges against that. Hybrid is the approach recommended
during the transition.

**Limits.** The implementation (`kyber-py`) is pure Python: correct against the standard but not
constant-time and not independently audited. The code isolates it behind two functions so a vetted
library (liboqs, a FIPS-validated module) can replace it without changing the file format.
