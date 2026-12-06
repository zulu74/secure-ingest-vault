"""Sessions, idle timeout, step-up and lockout.

This module is the part of "who is at the keyboard" that does NOT depend on how a person proves
who they are. A verifier (a WebAuthn passkey check, planned) hands it an `AuthResult`; this
module then decides how long that proof is good for:

* Idle timeout   no activity for `idle_timeout` seconds ends the session (walk away, it locks).
* Absolute limit a session never lasts longer than `absolute_timeout`, however active.
* Step-up        sensitive actions need a verification newer than `step_up_window` seconds, so
                 a session left open on an unlocked screen cannot read records on its own.
* Lockout        repeated failures lock the account with exponentially growing delays.
* One session    by default a new login replaces the old one.

Defaults follow NIST SP 800-63B-4 for the highest assurance level (inactivity within 15 minutes,
12 hours overall); the vault is stricter on idle time. Biometrics are never the credential
here: they only unlock a key on the person's device, and `user_verified` records that this
happened.

Only a SHA-256 of each session token is kept, and the audit log never sees the token itself.
The clock is injectable so tests can move time without sleeping.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from vault.audit import AuditLog

ROLES = frozenset({"reader", "reviewer", "admin"})
_USER_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


class AuthError(Exception):
    """Authentication failed. Messages are deliberately short."""


class Locked(AuthError):
    """The account is temporarily locked after repeated failures."""


class SessionExpired(AuthError):
    """No such session, or it timed out. The person must log in again."""


class StepUpRequired(AuthError):
    """The session is valid but the action needs a fresh verification."""


class NotAuthorised(AuthError):
    """The person is signed in but their role does not allow this."""


@dataclass(frozen=True)
class AuthPolicy:
    idle_timeout: float = 120.0
    absolute_timeout: float = 12 * 3600.0
    step_up_window: float = 60.0
    max_failures: int = 5
    lockout_base: float = 30.0
    lockout_max: float = 900.0
    max_sessions_per_user: int = 1
    require_user_verification: bool = True

    def __post_init__(self) -> None:
        if min(self.idle_timeout, self.absolute_timeout, self.step_up_window) <= 0:
            raise ValueError("timeouts must be positive")
        if self.idle_timeout > self.absolute_timeout:
            raise ValueError("idle timeout cannot exceed the absolute timeout")
        if self.max_failures < 1 or self.max_sessions_per_user < 1:
            raise ValueError("max_failures and max_sessions_per_user must be at least 1")
        if self.lockout_base <= 0 or self.lockout_max < self.lockout_base:
            raise ValueError("lockout_max must be at least lockout_base, and both positive")


@dataclass(frozen=True)
class AuthResult:
    """What a verifier returns after checking a person's credential."""

    user_id: str
    user_verified: bool  # the device confirmed a fingerprint, face or PIN on the spot


@dataclass
class _Session:
    user_id: str
    sid: str
    created: float
    last_seen: float
    verified_at: float


@dataclass
class _Failures:
    count: int = 0
    strikes: int = 0
    locked_until: float = 0.0


@dataclass
class SessionManager:
    policy: AuthPolicy
    audit: AuditLog
    clock: Callable[[], float] = time.monotonic
    _sessions: dict[str, _Session] = field(default_factory=dict, init=False, repr=False)
    _failures: dict[str, _Failures] = field(default_factory=dict, init=False, repr=False)

    # -- helpers -----------------------------------------------------------------------------
    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _drop(self, key: str, reason: str) -> None:
        session = self._sessions.pop(key, None)
        if session is not None:
            self.audit.append(session.user_id, "session_ended", session.sid, {"reason": reason})

    def _get(self, token: str) -> tuple[str, _Session]:
        key = self._digest(token)
        session = self._sessions.get(key)
        if session is None:
            raise SessionExpired("please sign in again")
        now = self.clock()
        if now - session.created > self.policy.absolute_timeout:
            self._drop(key, "absolute timeout")
            raise SessionExpired("please sign in again")
        if now - session.last_seen > self.policy.idle_timeout:
            self._drop(key, "idle timeout")
            raise SessionExpired("please sign in again")
        return key, session

    def _check_verifier_result(self, result: AuthResult, action: str) -> None:
        if self.policy.require_user_verification and not result.user_verified:
            self.audit.append(result.user_id, action, "-", {"reason": "no user verification"})
            raise AuthError("the device did not verify the person")

    # -- lockout -----------------------------------------------------------------------------
    def is_locked(self, user_id: str) -> bool:
        return self.clock() < self._failures.get(user_id, _Failures()).locked_until

    def record_failure(self, user_id: str) -> None:
        """Call when a credential check fails. Locks the account after `max_failures`."""
        state = self._failures.setdefault(user_id, _Failures())
        state.count += 1
        self.audit.append(user_id, "auth_failed", "-", {"count": state.count})
        if state.count >= self.policy.max_failures:
            delay = min(self.policy.lockout_base * 2**state.strikes, self.policy.lockout_max)
            state.strikes += 1
            state.count = 0
            state.locked_until = self.clock() + delay
            self.audit.append(user_id, "account_locked", "-", {"seconds": delay})

    # -- session lifecycle -------------------------------------------------------------------
    def login(self, result: AuthResult) -> str:
        """Start a session. Returns the token the caller must present from now on."""
        if self.is_locked(result.user_id):
            self.audit.append(result.user_id, "login_denied", "-", {"reason": "locked"})
            raise Locked("account is temporarily locked")
        self._check_verifier_result(result, "login_denied")
        mine = [k for k, s in self._sessions.items() if s.user_id == result.user_id]
        while len(mine) >= self.policy.max_sessions_per_user:
            self._drop(mine.pop(0), "replaced by new login")
        token = secrets.token_urlsafe(32)
        now = self.clock()
        key = self._digest(token)
        self._sessions[key] = _Session(result.user_id, key[:12], now, now, now)
        self._failures.pop(result.user_id, None)
        self.audit.append(result.user_id, "login", key[:12], {})
        return token

    def touch(self, token: str) -> str:
        """Record activity and return the user id. Raises if the session has expired."""
        _, session = self._get(token)
        session.last_seen = self.clock()
        return session.user_id

    def require_fresh(self, token: str, action: str) -> str:
        """For sensitive actions: the session must exist AND have been verified recently."""
        _, session = self._get(token)
        now = self.clock()
        if now - session.verified_at > self.policy.step_up_window:
            self.audit.append(session.user_id, "step_up_required", session.sid, {"action": action})
            raise StepUpRequired("please verify again")
        session.last_seen = now
        return session.user_id

    def step_up(self, token: str, result: AuthResult) -> None:
        """Refresh the verification time. Must be the same person who owns the session."""
        _, session = self._get(token)
        if result.user_id != session.user_id:
            self.audit.append(
                session.user_id, "step_up_denied", session.sid, {"reason": "other user"}
            )
            raise AuthError("verification does not match this session")
        self._check_verifier_result(result, "step_up_denied")
        now = self.clock()
        session.verified_at = now
        session.last_seen = now
        self.audit.append(session.user_id, "step_up", session.sid, {})

    def peek(self, token: str) -> dict[str, float | str] | None:
        """Read-only status for a screen to show a countdown. Does NOT count as activity."""
        session = self._sessions.get(self._digest(token))
        if session is None:
            return None
        now = self.clock()
        idle_left = self.policy.idle_timeout - (now - session.last_seen)
        total_left = self.policy.absolute_timeout - (now - session.created)
        if min(idle_left, total_left) <= 0:
            return None
        return {
            "user": session.user_id,
            "idle_left": round(idle_left, 1),
            "total_left": round(total_left, 1),
            "fresh_for": round(
                max(0.0, self.policy.step_up_window - (now - session.verified_at)), 1
            ),
        }

    def logout(self, token: str) -> None:
        key = self._digest(token)
        if key in self._sessions:
            self._drop(key, "logout")

    def revoke_user(self, user_id: str, reason: str = "revoked") -> int:
        """End every session of one person (for example after a lost laptop). Returns the count."""
        keys = [k for k, s in self._sessions.items() if s.user_id == user_id]
        for key in keys:
            self._drop(key, reason)
        return len(keys)

    def active_sessions(self) -> int:
        return len(self._sessions)


@dataclass(frozen=True)
class UserEntry:
    user_id: str
    roles: frozenset[str]
    classes: frozenset[str]


class Directory:
    """Who exists, what role they hold and which data classes a reader may see."""

    def __init__(self, users: dict[str, UserEntry]) -> None:
        self._users = users

    @classmethod
    def from_dict(cls, raw: dict) -> Directory:
        users: dict[str, UserEntry] = {}
        for user_id, spec in raw.get("users", {}).items():
            if not _USER_RE.fullmatch(user_id):
                raise ValueError(f"invalid user id {user_id!r}")
            roles = frozenset(spec.get("roles", []))
            unknown = roles - ROLES
            if unknown:
                raise ValueError(f"unknown role(s) for {user_id}: {sorted(unknown)}")
            users[user_id] = UserEntry(user_id, roles, frozenset(spec.get("classes", [])))
        return cls(users)

    def get(self, user_id: str) -> UserEntry | None:
        return self._users.get(user_id)

    def grants(self) -> dict[str, set[str]]:
        """Decrypt-gate grants: only people holding the reader role may read any class."""
        return {u.user_id: set(u.classes) for u in self._users.values() if "reader" in u.roles}
