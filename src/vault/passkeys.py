"""Passkey (WebAuthn) verifier: fingerprint, face or PIN on the person's own device.

How it works. The device holds a private key that never leaves it. To sign in, the server sends a
random one-time challenge; the browser asks the device to sign it, and the device only does so
after the person passes a fingerprint, face or PIN check ("user verification"). The server checks
the signature against the stored PUBLIC key. The biometric itself never leaves the device and is
never seen or stored here, which also keeps this out of the way of storing biometric data about
people (POPIA special personal information).

Rules enforced:
* user verification is always required, so a stolen, unlocked device is not enough on its own;
* the signature must be bound to this site's origin and relying-party id, so a look-alike
  phishing site gets nothing usable;
* each challenge is single-use and expires in 2 minutes;
* a counter that goes backwards is treated as a possible cloned authenticator and refused;
* enrolling a new device needs a one-time code issued by an administrator;
* failures are counted toward the lockout in `auth.SessionManager`, and every step is audited.

Needs the optional `webauthn` package: `pip install -e ".[passkeys]"`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import options_to_json
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from vault.audit import AuditLog
from vault.auth import AuthError, AuthResult, Directory, Locked, SessionManager
from vault.fsutil import private_dir

CHALLENGE_TTL = 120.0
ENROLMENT_TTL = 600.0


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass
class StoredCredential:
    credential_id: str
    user_id: str
    public_key: str
    sign_count: int
    label: str


class CredentialStore:
    """Public keys only, in a JSON file with owner-only permissions. Nothing here is secret
    enough to sign in with, but it is still access-controlled and written atomically."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        private_dir(self.path.parent)

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def _save(self, data: dict[str, dict[str, Any]]) -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.path)

    def add(self, cred: StoredCredential) -> None:
        data = self._load()
        data[cred.credential_id] = cred.__dict__.copy()
        self._save(data)

    def get(self, credential_id: str) -> StoredCredential | None:
        raw = self._load().get(credential_id)
        return StoredCredential(**raw) if raw else None

    def for_user(self, user_id: str) -> list[StoredCredential]:
        return [StoredCredential(**v) for v in self._load().values() if v["user_id"] == user_id]

    def update_count(self, credential_id: str, count: int) -> None:
        data = self._load()
        data[credential_id]["sign_count"] = count
        self._save(data)

    def remove_user(self, user_id: str) -> int:
        data = self._load()
        keep = {k: v for k, v in data.items() if v["user_id"] != user_id}
        self._save(keep)
        return len(data) - len(keep)


@dataclass
class _Challenge:
    challenge: bytes
    user_id: str
    kind: str  # "register", "login" or "stepup"
    expires: float


class PasskeyVerifier:
    def __init__(
        self,
        *,
        rp_id: str,
        rp_name: str,
        origin: str,
        store: CredentialStore,
        sessions: SessionManager,
        directory: Directory,
        audit: AuditLog,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rp_id, self.rp_name, self.origin = rp_id, rp_name, origin
        self.store, self.sessions, self.directory, self.audit = store, sessions, directory, audit
        self.clock = clock
        self._challenges: dict[str, _Challenge] = {}
        self._enrolments: dict[str, tuple[str, float]] = {}  # sha256(code) -> (user, expires)

    # -- enrolment ---------------------------------------------------------------------------
    def issue_enrolment_code(self, user_id: str, issued_by: str) -> str:
        """An administrator hands this code to the person; it works once, for 10 minutes."""
        if self.directory.get(user_id) is None:
            raise ValueError("unknown user")
        code = secrets.token_urlsafe(12)
        digest = hashlib.sha256(code.encode()).hexdigest()
        self._enrolments[digest] = (user_id, self.clock() + ENROLMENT_TTL)
        self.audit.append(issued_by, "enrolment_issued", user_id, {})
        return code

    def begin_registration(self, user_id: str, code: str) -> tuple[str, str]:
        digest = hashlib.sha256(code.encode()).hexdigest()
        entry = self._enrolments.pop(digest, None)
        if entry is None or entry[0] != user_id or self.clock() > entry[1]:
            self.audit.append(user_id, "enrolment_denied", "-", {})
            raise AuthError("enrolment code is not valid")
        options = generate_registration_options(
            rp_id=self.rp_id,
            rp_name=self.rp_name,
            user_id=user_id.encode(),
            user_name=user_id,
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=_unb64u(c.credential_id))
                for c in self.store.for_user(user_id)
            ],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.DISCOURAGED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        return self._new_ticket(options.challenge, user_id, "register"), options_to_json(options)

    def finish_registration(
        self, ticket: str, credential: str | dict, label: str = "device"
    ) -> None:
        ch = self._take(ticket, "register")
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=ch.challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                require_user_verification=True,
            )
        except Exception:  # noqa: BLE001  # the library raises many types; all mean "refuse"
            self.audit.append(ch.user_id, "passkey_register_failed", "-", {})
            raise AuthError("could not register this device") from None
        cred_id = _b64u(verified.credential_id)
        self.store.add(
            StoredCredential(
                cred_id,
                ch.user_id,
                _b64u(verified.credential_public_key),
                verified.sign_count,
                label[:40],
            )
        )
        self.audit.append(ch.user_id, "passkey_registered", cred_id[:12], {})

    # -- sign-in and step-up -----------------------------------------------------------------
    def begin_login(self, user_id: str) -> tuple[str, str]:
        return self._begin_assertion(user_id, "login")

    def begin_step_up(self, token: str) -> tuple[str, str]:
        user = self.sessions.touch(token)
        return self._begin_assertion(user, "stepup")

    def finish_login(self, ticket: str, credential: str | dict) -> str:
        result = self._verify_assertion(ticket, credential, "login")
        return self.sessions.login(result)

    def finish_step_up(self, token: str, ticket: str, credential: str | dict) -> None:
        result = self._verify_assertion(ticket, credential, "stepup")
        self.sessions.step_up(token, result)

    # -- internals ---------------------------------------------------------------------------
    def _begin_assertion(self, user_id: str, kind: str) -> tuple[str, str]:
        if self.sessions.is_locked(user_id):
            raise Locked("account is temporarily locked")
        # Unknown users get ordinary-looking options (empty list) so this does not reveal
        # who exists; the sign-in then simply fails.
        known = self.directory.get(user_id) is not None
        creds = self.store.for_user(user_id) if known else []
        allow = [PublicKeyCredentialDescriptor(id=_unb64u(c.credential_id)) for c in creds]
        options = generate_authentication_options(
            rp_id=self.rp_id,
            allow_credentials=allow,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return self._new_ticket(options.challenge, user_id, kind), options_to_json(options)

    def _verify_assertion(self, ticket: str, credential: str | dict, kind: str) -> AuthResult:
        ch = self._take(ticket, kind)
        user = ch.user_id
        if self.sessions.is_locked(user):
            raise Locked("account is temporarily locked")
        try:
            raw = json.loads(credential) if isinstance(credential, str) else credential
            stored = self.store.get(raw["id"])
            if stored is None or stored.user_id != user:
                raise ValueError("credential does not belong to this person")
            verified = verify_authentication_response(
                credential=raw,
                expected_challenge=ch.challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self.origin,
                credential_public_key=_unb64u(stored.public_key),
                credential_current_sign_count=stored.sign_count,
                require_user_verification=True,
            )
        except Exception as exc:  # noqa: BLE001  # every failure looks the same to the caller
            if "sign count" in str(exc):
                self.audit.append(user, "passkey_clone_suspected", "-", {})
            self.sessions.record_failure(user)
            raise AuthError("sign-in failed") from None
        self.store.update_count(stored.credential_id, verified.new_sign_count)
        return AuthResult(user, verified.user_verified)

    def _new_ticket(self, challenge: bytes, user_id: str, kind: str) -> str:
        now = self.clock()
        self._challenges = {k: v for k, v in self._challenges.items() if v.expires > now}
        ticket = secrets.token_urlsafe(24)
        self._challenges[ticket] = _Challenge(challenge, user_id, kind, now + CHALLENGE_TTL)
        return ticket

    def _take(self, ticket: str, kind: str) -> _Challenge:
        ch = self._challenges.pop(ticket, None)  # single use, even if it later fails
        if ch is None or ch.kind != kind or self.clock() > ch.expires:
            raise AuthError("sign-in failed")
        return ch
