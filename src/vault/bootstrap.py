"""Set up the keys and secrets a vault needs, and wire the parts together."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from vault.audit import AuditLog
from vault.fsutil import private_dir, write_new
from vault.gate import CanaryRegistry, DecryptGate, TokenBucket
from vault.inspection import PolicyStore, Scanner
from vault.keys import PrivateKeyStore, PublicKeyring
from vault.pipeline import Pipeline

HOLD_KEY = "hold-v1"
FORENSICS_KEY = "forensics-v1"


def required_key_ids(policy_dir: Path) -> list[str]:
    """Every key the policies need, plus the shared hold and forensics keys."""
    store = PolicyStore(policy_dir)
    ids = {HOLD_KEY, FORENSICS_KEY}
    for path in sorted(Path(policy_dir).glob("*.json")):
        policy = store.get(path.stem)
        ids.update({policy.key_id, policy.backup_key})
    return sorted(ids)


def ensure_secret(path: Path, size: int = 32) -> bytes:
    """Read a random secret from `path`, creating it (mode 0600) on first use."""
    if not path.exists():
        private_dir(path.parent)
        write_new(path, os.urandom(size).hex().encode(), mode=0o600)
    return bytes.fromhex(path.read_text().strip())


def init_keys(store: PrivateKeyStore, key_ids: list[str]) -> list[str]:
    """Create any keys that do not exist yet. Returns the ids that were created."""
    created = []
    for key_id in key_ids:
        if not store.exists(key_id):
            store.generate(key_id)
            created.append(key_id)
    return created


@dataclass
class Layout:
    """Where everything lives. Data, public keys, private keys and secrets are kept apart."""

    data_dir: Path
    key_dir: Path
    policy_dir: Path
    audit_dir: Path | None = None  # keep the audit log on its own volume if you can

    @property
    def pub(self) -> Path:
        return self.key_dir / "pub"

    @property
    def priv(self) -> Path:
        return self.key_dir / "priv"

    @property
    def audit_path(self) -> Path:
        return (self.audit_dir or self.data_dir) / "audit.log"


def build_pipeline(
    layout: Layout,
    *,
    passphrase: str | None = None,
    scanner: Scanner | None = None,
    reviewers: set[str] | None = None,
    scrypt_n: int | None = None,
) -> Pipeline:
    """The ingest worker. Without a passphrase it holds public keys only (cannot decrypt)."""
    audit = AuditLog(layout.audit_path, ensure_secret(layout.key_dir / "audit.key"))
    hold_store = None
    if passphrase is not None:
        kwargs = {"scrypt_n": scrypt_n} if scrypt_n else {}
        hold_store = PrivateKeyStore(layout.priv, layout.pub, passphrase, **kwargs)
    return Pipeline(
        layout.data_dir,
        PolicyStore(layout.policy_dir),
        PublicKeyring(layout.pub),
        audit,
        hold_store=hold_store,
        scanner=scanner,
        reviewers=reviewers,
    )


def build_gate(
    layout: Layout,
    passphrase: str,
    grants: dict[str, set[str]],
    *,
    limiter: TokenBucket | None = None,
    alert=None,
    scrypt_n: int | None = None,
) -> DecryptGate:
    kwargs = {"scrypt_n": scrypt_n} if scrypt_n else {}
    store = PrivateKeyStore(layout.priv, layout.pub, passphrase, **kwargs)
    audit = AuditLog(layout.audit_path, ensure_secret(layout.key_dir / "audit.key"))
    canaries = CanaryRegistry(
        layout.key_dir / "canaries.json", ensure_secret(layout.key_dir / "canary.key")
    )
    return DecryptGate(
        layout.data_dir, store, audit, grants, limiter=limiter, canaries=canaries, alert=alert
    )


def load_grants(path: Path) -> dict[str, set[str]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    return {name: set(classes) for name, classes in raw.items()}
