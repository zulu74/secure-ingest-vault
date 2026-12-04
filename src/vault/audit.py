"""Tamper-evident audit log.

Each entry carries an HMAC over its own content AND the previous entry's HMAC, forming a chain.
Editing, deleting or re-ordering any entry breaks every MAC after it. Without the audit key, an
attacker cannot forge a consistent chain.

LIMITS: truncating the END of the log is only caught if you compare against a head value and
count you stored somewhere else (pass `expected_head`/`expected_count` to `verify`). Anyone who
holds the audit key can rewrite history, so in production the key belongs in a KMS/HSM and the
head should be anchored in an external append-only system. Entries must never contain secrets
or personal data: record ids, hashes, counts and codes only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # POSIX file locking; absent on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

GENESIS = "0" * 64


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    head: str
    broken_at: int | None = None
    reason: str = ""


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")


class AuditLog:
    def __init__(self, path: Path, key: bytes) -> None:
        if len(key) < 16:
            raise ValueError("audit key too short")
        self.path = Path(path)
        self._key = key
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.touch(mode=0o600, exist_ok=True)

    def _mac(self, entry: dict[str, Any]) -> str:
        return hmac.new(self._key, _canonical(entry), hashlib.sha256).hexdigest()

    def _read_entries(self) -> list[dict[str, Any]]:
        with self.path.open("r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def append(
        self, actor: str, action: str, subject: str, details: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        with self._lock, self.path.open("a+", encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                fh.seek(0)
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
                prev = json.loads(lines[-1])["mac"] if lines else GENESIS
                entry: dict[str, Any] = {
                    "seq": len(lines) + 1,
                    "ts": datetime.now(UTC).isoformat(timespec="seconds"),
                    "actor": actor,
                    "action": action,
                    "subject": subject,
                    "details": details or {},
                    "prev": prev,
                }
                entry["mac"] = self._mac(entry)
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
                return entry
            finally:
                if fcntl is not None:
                    fcntl.flock(fh, fcntl.LOCK_UN)

    def verify(
        self, *, expected_head: str | None = None, expected_count: int | None = None
    ) -> VerifyResult:
        try:
            entries = self._read_entries()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return VerifyResult(False, 0, GENESIS, 1, "log is not valid JSON lines")
        prev = GENESIS
        for index, entry in enumerate(entries, start=1):
            claimed = entry.get("mac", "")
            body = {k: v for k, v in entry.items() if k != "mac"}
            if entry.get("seq") != index:
                return VerifyResult(False, len(entries), prev, index, "sequence broken")
            if entry.get("prev") != prev:
                return VerifyResult(False, len(entries), prev, index, "chain broken")
            if not hmac.compare_digest(claimed, self._mac(body)):
                return VerifyResult(False, len(entries), prev, index, "entry was modified")
            prev = claimed
        if expected_count is not None and len(entries) != expected_count:
            return VerifyResult(False, len(entries), prev, None, "entry count differs (truncated?)")
        if expected_head is not None and prev != expected_head:
            return VerifyResult(False, len(entries), prev, None, "head differs (truncated?)")
        return VerifyResult(True, len(entries), prev)

    def entries(self) -> list[dict[str, Any]]:
        return self._read_entries()
