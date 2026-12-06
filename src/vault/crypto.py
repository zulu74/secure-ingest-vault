"""Envelope encryption with a hybrid classical + post-quantum key wrap.

Every record is encrypted with its own random 256-bit data key (AES-256-GCM). That data key is
wrapped for the recipient with a KEK derived from TWO key agreements run side by side:

* X25519 (classical elliptic curve), and
* ML-KEM (NIST FIPS 203, post-quantum), at one of two strengths (see PROFILES).

Both shared secrets go through HKDF together with the ciphertexts and the recipient's public
keys. An attacker has to break BOTH algorithms to recover the data key. This protects against
"harvest now, decrypt later": data stolen today stays unreadable even if elliptic curves fall
to a future quantum computer, and the scheme is still safe if a flaw is found in the newer
ML-KEM code.

Two profiles exist. "standard" is X25519 + ML-KEM-768 with HKDF-SHA-256. "cnsa2" is X25519 +
ML-KEM-1024 with HKDF-SHA-384, the parameter sets the NSA's CNSA 2.0 suite requires. New keys
default to cnsa2; keys and data made under standard stay readable. The profile is named in every
key and every envelope, and decryption refuses a mismatch.

The record id, the key id and the purpose are bound into the AEAD associated data, so a valid
envelope cannot be moved to another record or reused for another purpose.

LIMITS (see docs/THREAT_MODEL.md): the ML-KEM implementation here is the pure-Python
`kyber-py` package. It is correct, but it is not constant-time and has not been audited. For
production, swap in a vetted implementation (for example liboqs or a FIPS-validated module)
behind the same two functions. Python also cannot reliably wipe key material from memory.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

ENVELOPE_VERSION = 1
KEM_NAME = "X25519+ML-KEM-768"  # the "standard" profile; kept for compatibility
KEM_NAME_CNSA2 = "X25519+ML-KEM-1024"
AEAD_NAME = "AES-256-GCM"
_KDF_SALT = b"secure-ingest-vault/v1/hybrid-kem"
_KEY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class Profile:
    """One set of algorithm parameters."""

    name: str
    mlkem: Any
    hash_cls: type


PROFILES: dict[str, Profile] = {
    KEM_NAME: Profile(KEM_NAME, ML_KEM_768, hashes.SHA256),
    KEM_NAME_CNSA2: Profile(KEM_NAME_CNSA2, ML_KEM_1024, hashes.SHA384),
}
PROFILE_ALIASES = {"standard": KEM_NAME, "cnsa2": KEM_NAME_CNSA2}
DEFAULT_PROFILE = "cnsa2"


def resolve_profile(name: str) -> Profile:
    """Accept an alias ("cnsa2") or a full name ("X25519+ML-KEM-1024")."""
    full = PROFILE_ALIASES.get(name, name)
    try:
        return PROFILES[full]
    except KeyError:
        raise ValueError(f"unknown crypto profile {name!r} (use standard or cnsa2)") from None


class DecryptionError(Exception):
    """Raised for every decryption failure. The message is deliberately uninformative."""


def validate_key_id(key_id: str) -> str:
    """Key ids become file names, so only a safe alphabet is allowed."""
    if not _KEY_ID_RE.fullmatch(key_id):
        raise ValueError("invalid key id (use lowercase letters, digits, - and _)")
    return key_id


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


@dataclass(frozen=True)
class PublicBundle:
    """What the ingest side needs: it can encrypt, but it cannot decrypt."""

    key_id: str
    x25519: bytes
    mlkem_ek: bytes
    kem: str = KEM_NAME

    def to_json(self) -> str:
        return json.dumps(
            {
                "key_id": self.key_id,
                "kem": self.kem,
                "x25519": _b64e(self.x25519),
                "mlkem_ek": _b64e(self.mlkem_ek),
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, text: str) -> PublicBundle:
        raw = json.loads(text)
        if raw.get("kem") not in PROFILES:
            raise ValueError("unsupported key type")
        return cls(
            validate_key_id(raw["key_id"]),
            _b64d(raw["x25519"]),
            _b64d(raw["mlkem_ek"]),
            raw["kem"],
        )


@dataclass(frozen=True)
class PrivateBundle:
    """The decryption keys. These live only in the key store, never next to the data."""

    public: PublicBundle
    x25519_private: bytes
    mlkem_dk: bytes

    @property
    def key_id(self) -> str:
        return self.public.key_id

    def to_json(self) -> str:
        return json.dumps(
            {
                "public": json.loads(self.public.to_json()),
                "x25519_private": _b64e(self.x25519_private),
                "mlkem_dk": _b64e(self.mlkem_dk),
            }
        )

    @classmethod
    def from_json(cls, text: str) -> PrivateBundle:
        raw = json.loads(text)
        return cls(
            PublicBundle.from_json(json.dumps(raw["public"])),
            _b64d(raw["x25519_private"]),
            _b64d(raw["mlkem_dk"]),
        )


def generate_keypair(key_id: str, profile: str = DEFAULT_PROFILE) -> PrivateBundle:
    """Create a fresh hybrid keypair under the chosen profile."""
    validate_key_id(key_id)
    prof = resolve_profile(profile)
    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_priv_raw = x_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ek, dk = prof.mlkem.keygen()
    return PrivateBundle(PublicBundle(key_id, x_pub, ek, prof.name), x_priv_raw, dk)


def _aad(record_id: str, key_id: str, purpose: str) -> bytes:
    return json.dumps(
        {"id": record_id, "key": key_id, "purpose": purpose, "v": ENVELOPE_VERSION},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _derive_kek(
    ss_classical: bytes, ss_pq: bytes, eph_pub: bytes, kem_ct: bytes, pub: PublicBundle
) -> bytes:
    """Combine both shared secrets. Binding the ciphertexts and public keys into the KDF input
    follows standard hybrid-KEM practice and stops mix-and-match attacks."""
    info = b"|".join(
        [
            b"hybrid-kem",
            pub.key_id.encode(),
            eph_pub,
            kem_ct,
            pub.x25519,
            _sha(pub.mlkem_ek, PROFILES[pub.kem].hash_cls),
        ]
    )
    return HKDF(
        algorithm=PROFILES[pub.kem].hash_cls(), length=32, salt=_KDF_SALT, info=info
    ).derive(ss_classical + ss_pq)


def _sha(data: bytes, hash_cls: type = hashes.SHA256) -> bytes:
    digest = hashes.Hash(hash_cls())
    digest.update(data)
    return digest.finalize()


def encrypt(plaintext: bytes, pub: PublicBundle, *, record_id: str, purpose: str) -> bytes:
    """Encrypt one record for `pub`. Needs no secret key, so ingest workers cannot decrypt."""
    aad = _aad(record_id, pub.key_id, purpose)
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)

    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ss_classical = eph.exchange(X25519PublicKey.from_public_bytes(pub.x25519))
    ss_pq, kem_ct = PROFILES[pub.kem].mlkem.encaps(pub.mlkem_ek)
    kek = _derive_kek(ss_classical, ss_pq, eph_pub, kem_ct, pub)

    wrap_nonce = os.urandom(12)
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, aad)

    header = {
        "v": ENVELOPE_VERSION,
        "kem": pub.kem,
        "aead": AEAD_NAME,
        "key_id": pub.key_id,
        "record_id": record_id,
        "purpose": purpose,
        "eph_x25519": _b64e(eph_pub),
        "mlkem_ct": _b64e(kem_ct),
        "wrap_nonce": _b64e(wrap_nonce),
        "wrapped_dek": _b64e(wrapped_dek),
        "nonce": _b64e(nonce),
        "ciphertext": _b64e(ciphertext),
    }
    return json.dumps(header, sort_keys=True).encode("utf-8")


def envelope_key_id(blob: bytes) -> str:
    """Read which key an envelope needs (the header is public, not secret)."""
    try:
        return validate_key_id(json.loads(blob)["key_id"])
    except (ValueError, KeyError, TypeError) as exc:
        raise DecryptionError("cannot decrypt") from exc


def decrypt(blob: bytes, priv: PrivateBundle, *, record_id: str, purpose: str) -> bytes:
    """Decrypt one record. Any problem raises DecryptionError with no detail."""
    try:
        env = json.loads(blob)
        if (
            env["v"] != ENVELOPE_VERSION
            or env["kem"] != priv.public.kem
            or env["aead"] != AEAD_NAME
            or env["key_id"] != priv.key_id
            or env["record_id"] != record_id
            or env["purpose"] != purpose
        ):
            raise DecryptionError("cannot decrypt")
        aad = _aad(record_id, priv.key_id, purpose)
        eph_pub = _b64d(env["eph_x25519"])
        kem_ct = _b64d(env["mlkem_ct"])
        ss_classical = X25519PrivateKey.from_private_bytes(priv.x25519_private).exchange(
            X25519PublicKey.from_public_bytes(eph_pub)
        )
        ss_pq = PROFILES[priv.public.kem].mlkem.decaps(priv.mlkem_dk, kem_ct)
        kek = _derive_kek(ss_classical, ss_pq, eph_pub, kem_ct, priv.public)
        dek = AESGCM(kek).decrypt(_b64d(env["wrap_nonce"]), _b64d(env["wrapped_dek"]), aad)
        return AESGCM(dek).decrypt(_b64d(env["nonce"]), _b64d(env["ciphertext"]), aad)
    except DecryptionError:
        raise
    except (InvalidTag, ValueError, KeyError, TypeError) as exc:
        raise DecryptionError("cannot decrypt") from exc
