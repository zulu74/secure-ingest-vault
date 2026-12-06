"""The policy enforcement point: every sensitive action passes through here.

A caller presents a session token, never a bare name. For each action `SecureOps` checks, in
order: the session is alive (idle and absolute timeouts), the verification is fresh (step-up),
the person's role allows the action, and then it calls the underlying component, which applies
its own rules (grants, purpose, rate limit, decoys, four-eyes) on top. Denials are audited.

The identity used for the four-eyes rule and for the audit trail is the one the session proves,
not a name typed on a command line.
"""

from __future__ import annotations

from dataclasses import dataclass

from vault.audit import AuditLog
from vault.auth import Directory, NotAuthorised, SessionManager
from vault.gate import DecryptGate
from vault.keys import PrivateKeyStore
from vault.pipeline import Item, Pipeline


@dataclass
class SecureOps:
    sessions: SessionManager
    directory: Directory
    gate: DecryptGate
    pipeline: Pipeline
    key_store: PrivateKeyStore
    audit: AuditLog

    def __post_init__(self) -> None:
        # One source of truth: the gate may only serve people the directory makes readers.
        self.gate.grants = self.directory.grants()

    def _authorise(self, token: str, action: str, role: str) -> str:
        user = self.sessions.require_fresh(token, action)
        entry = self.directory.get(user)
        if entry is None or role not in entry.roles:
            self.audit.append(user, "action_denied", action, {"reason": f"needs role {role}"})
            raise NotAuthorised("your role does not allow this")
        return user

    def read(self, token: str, item_id: str, purpose: str) -> bytes:
        user = self._authorise(token, "read", "reader")
        return self.gate.read(user, item_id, purpose)

    def release(self, token: str, item_id: str) -> Item:
        user = self._authorise(token, "release", "reviewer")
        return self.pipeline.release(item_id, user)

    def shred(self, token: str, key_id: str) -> None:
        user = self._authorise(token, "shred", "admin")
        self.audit.append(user, "key_shredded", key_id, {})
        self.key_store.destroy(key_id)
