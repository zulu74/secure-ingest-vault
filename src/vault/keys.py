"""Key storage, kept apart from the data.

Two stores, two privileges:

* `PublicKeyring`   public halves only. The ingest worker uses it: it can encrypt, never decrypt.
* `PrivateKeyStore` private halves, each wrapped with a key derived from a passphrase (scrypt).
                    Only the decrypt gate and the hold-release step get one.

An attacker who steals the data directory gets scrambled bytes. One who also steals the key
directory still needs the passphrase, which lives in neither place. Deleting a key
("crypto-shredding") makes everything encrypted under it permanently unreadable.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from vault.crypto import (
    DEFAULT_PROFILE,
    DecryptionError,
    PrivateBundle,
    PublicBundle,
    generate_keypair,
    validate_key_id,
)
from vault.fsutil import private_dir, shred_file, write_new

SCRYPT_N = 2**15  # about 32 MB of memory; raise for production
SCRYPT_R = 8
SCRYPT_P = 1


class PublicKeyring:
    """Read-only access to public keys."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def get(self, key_id: str) -> PublicBundle:
        validate_key_id(key_id)
        path = self.directory / f"{key_id}.pub.json"
        try:
            return PublicBundle.from_json(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise KeyError(f"no public key {key_id!r}") from exc


class PrivateKeyStore:
    """Passphrase-protected private keys, plus their public halves."""

    def __init__(
        self,
        directory: Path,
        public_directory: Path,
        passphrase: str,
        *,
        scrypt_n: int = SCRYPT_N,
        profile: str = DEFAULT_PROFILE,
    ) -> None:
        if not passphrase:
            raise ValueError("a passphrase is required")
        self.directory = private_dir(Path(directory))
        self.public_directory = Path(public_directory)
        self.public_directory.mkdir(parents=True, exist_ok=True)
        self._passphrase = passphrase.encode("utf-8")
        self._n = scrypt_n
        self.profile = profile

    def _path(self, key_id: str) -> Path:
        return self.directory / f"{validate_key_id(key_id)}.key.json"

    def _derive(self, salt: bytes, n: int, r: int, p: int) -> bytes:
        return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(self._passphrase)

    def generate(self, key_id: str) -> PublicBundle:
        """Create a keypair. Refuses to overwrite an existing key."""
        path = self._path(key_id)
        if path.exists():
            raise FileExistsError(f"key {key_id!r} already exists")
        bundle = generate_keypair(key_id, self.profile)
        salt = os.urandom(16)
        nonce = os.urandom(12)
        wrapping = self._derive(salt, self._n, SCRYPT_R, SCRYPT_P)
        ciphertext = AESGCM(wrapping).encrypt(nonce, bundle.to_json().encode(), key_id.encode())
        record = {
            "key_id": key_id,
            "kdf": "scrypt",
            "n": self._n,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }
        write_new(path, json.dumps(record).encode(), mode=0o600)
        write_new(
            self.public_directory / f"{key_id}.pub.json",
            bundle.public.to_json().encode(),
            mode=0o644,
        )
        return bundle.public

    def load(self, key_id: str) -> PrivateBundle:
        """Unlock a private key. A wrong passphrase and a missing key look the same."""
        path = self._path(key_id)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            wrapping = self._derive(
                base64.b64decode(record["salt"]), record["n"], record["r"], record["p"]
            )
            plain = AESGCM(wrapping).decrypt(
                base64.b64decode(record["nonce"]),
                base64.b64decode(record["ciphertext"]),
                key_id.encode(),
            )
            return PrivateBundle.from_json(plain.decode("utf-8"))
        except (FileNotFoundError, InvalidTag, ValueError, KeyError) as exc:
            raise DecryptionError("cannot unlock key") from exc

    def destroy(self, key_id: str) -> None:
        """Crypto-shred: remove the key so data encrypted under it can never be read again."""
        path = self._path(key_id)
        if path.exists():
            shred_file(path)
        (self.public_directory / f"{key_id}.pub.json").unlink(missing_ok=True)

    def exists(self, key_id: str) -> bool:
        return self._path(key_id).exists()
