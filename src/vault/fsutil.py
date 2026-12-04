"""Small filesystem helpers: create-only writes and best-effort secure deletion."""

from __future__ import annotations

import os
import re
from pathlib import Path

_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def valid_item_id(item_id: str) -> str:
    """Item ids are 32 hex characters. Anything else is rejected (blocks path traversal)."""
    if not _ID_RE.fullmatch(item_id):
        raise ValueError("invalid item id")
    return item_id


def private_dir(path: Path) -> Path:
    """Create a directory readable only by the owner."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def write_new(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write a file that must not already exist (O_EXCL). Never overwrites."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def shred_file(path: Path) -> None:
    """Overwrite a file with zeros, then delete it.

    Best effort only: on SSDs, copy-on-write filesystems and journals, overwriting does not
    guarantee the old bytes are gone. The real protection is that plaintext lives on tmpfs
    (see docker-compose.yml) and that long-lived data is encrypted.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    with path.open("r+b") as fh:
        remaining = size
        chunk = b"\x00" * (1024 * 1024)
        while remaining > 0:
            fh.write(chunk[: min(len(chunk), remaining)])
            remaining -= len(chunk)
        fh.flush()
        os.fsync(fh.fileno())
    path.unlink()
