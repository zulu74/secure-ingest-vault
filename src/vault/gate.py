"""The decrypt gate: the only door to plaintext, and a deliberately narrow one.

* One record per call. There is no "list everything and decrypt it" function.
* Per-person grants: a principal may only read classifications it was granted.
* A purpose is required and written to the audit log.
* A token bucket limits how fast anyone can read, so a stolen account cannot bulk-export.
* Reading a decoy ("canary") record raises an alert.
* Every outcome, allowed or denied, is audited.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Callable
from pathlib import Path

from vault import crypto
from vault.audit import AuditLog
from vault.fsutil import valid_item_id
from vault.keys import PrivateKeyStore


class AccessDenied(Exception):
    pass


class RateLimited(Exception):
    pass


class TokenBucket:
    """Allows `capacity` reads at once, refilling at `per_minute` tokens per minute."""

    def __init__(
        self,
        capacity: int = 5,
        per_minute: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.capacity = capacity
        self.rate = per_minute / 60.0
        self.clock = clock
        self._state: dict[str, tuple[float, float]] = {}

    def take(self, principal: str) -> bool:
        now = self.clock()
        tokens, last = self._state.get(principal, (float(self.capacity), now))
        tokens = min(float(self.capacity), tokens + (now - last) * self.rate)
        if tokens < 1.0:
            self._state[principal] = (tokens, now)
            return False
        self._state[principal] = (tokens - 1.0, now)
        return True


class CanaryRegistry:
    """Remembers which record ids are decoys, as HMACs so the list itself reveals nothing."""

    def __init__(self, path: Path, secret: bytes) -> None:
        self.path = Path(path)
        self._secret = secret

    def _tag(self, item_id: str) -> str:
        return hmac.new(self._secret, item_id.encode(), hashlib.sha256).hexdigest()

    def _load(self) -> set[str]:
        try:
            return set(json.loads(self.path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            return set()

    def add(self, item_id: str) -> None:
        tags = self._load() | {self._tag(item_id)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(sorted(tags)), encoding="utf-8")
        self.path.chmod(0o600)

    def is_canary(self, item_id: str) -> bool:
        return self._tag(item_id) in self._load()


class DecryptGate:
    def __init__(
        self,
        data_dir: Path,
        store: PrivateKeyStore,
        audit: AuditLog,
        grants: dict[str, set[str]],
        *,
        limiter: TokenBucket | None = None,
        canaries: CanaryRegistry | None = None,
        alert: Callable[[str], None] | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.store = store
        self.audit = audit
        self.grants = grants
        self.limiter = limiter or TokenBucket()
        self.canaries = canaries
        self.alert = alert or (lambda message: None)

    def read(self, principal: str, item_id: str, purpose: str) -> bytes:
        valid_item_id(item_id)
        if not purpose.strip():
            self.audit.append(principal, "read_denied", item_id, {"reason": "no purpose"})
            raise AccessDenied("a purpose is required")
        manifest_path = self.data_dir / "manifests" / f"{item_id}.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.audit.append(principal, "read_denied", item_id, {"reason": "unknown record"})
            raise AccessDenied("not available") from None
        if manifest["state"] != "promoted" or manifest["classification"] not in self.grants.get(
            principal, set()
        ):
            self.audit.append(principal, "read_denied", item_id, {"reason": "not granted"})
            raise AccessDenied("not available")
        if not self.limiter.take(principal):
            self.audit.append(principal, "rate_limited", item_id, {})
            self.alert(f"rate limit hit by {principal}")
            raise RateLimited("too many reads; slow down")
        if self.canaries is not None and self.canaries.is_canary(item_id):
            self.audit.append(principal, "CANARY_TRIGGERED", item_id, {"purpose": purpose})
            self.alert(f"decoy record {item_id} was read by {principal}")
        blob = (self.data_dir / "promoted" / f"{item_id}.siv").read_bytes()
        plain = crypto.decrypt(
            blob, self.store.load(manifest["key_id"]), record_id=item_id, purpose="promoted"
        )
        self.audit.append(principal, "read", item_id, {"purpose": purpose, "bytes": len(plain)})
        return plain
