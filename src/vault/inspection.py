"""Inspectors: everything a file must pass before it may leave quarantine.

Each inspector returns findings. A BLOCK finding rejects the file. A WARN finding puts it on
HOLD for a second person to review. Principles:

* Fail closed: if a check cannot run (for example the antivirus daemon is down), the file is
  blocked, not waved through.
* Never log content: findings carry codes and counts, never the values they matched.
* Trust content, not names: the file type comes from its bytes, not its extension.
"""

from __future__ import annotations

import csv
import io
import json
import re
import socket
import statistics
import struct
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from pathlib import Path
from random import Random
from typing import Any

# ---------------------------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------------------------


class Severity(StrEnum):
    BLOCK = "block"
    WARN = "warn"
    INFO = "info"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity.value, "message": self.message}


@dataclass(frozen=True)
class Column:
    name: str
    type: str = "string"
    pattern: str | None = None


@dataclass(frozen=True)
class Policy:
    name: str
    classification: str
    key_id: str
    allowed_extensions: tuple[str, ...]
    max_bytes: int
    columns: tuple[Column, ...]
    allow_sa_id_columns: tuple[str, ...] = ()
    max_rows: int = 200_000
    backup_key_id: str = ""

    @property
    def backup_key(self) -> str:
        """Backups use their own key per classification, so shredding a class also shreds its
        backups (and restoring a backup is a separate privilege from reading live data)."""
        return self.backup_key_id or f"{self.classification}-backup-v1"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Policy:
        return cls(
            name=raw["name"],
            classification=raw["classification"],
            key_id=raw["key_id"],
            allowed_extensions=tuple(raw["allowed_extensions"]),
            max_bytes=int(raw["max_bytes"]),
            columns=tuple(Column(**c) for c in raw["columns"]),
            allow_sa_id_columns=tuple(raw.get("allow_sa_id_columns", ())),
            max_rows=int(raw.get("max_rows", 200_000)),
            backup_key_id=raw.get("backup_key_id", ""),
        )


_POLICY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class PolicyStore:
    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)

    def get(self, name: str) -> Policy:
        if not _POLICY_NAME_RE.fullmatch(name):
            raise KeyError("unknown policy")
        path = self.directory / f"{name}.json"
        try:
            return Policy.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError as exc:
            raise KeyError("unknown policy") from exc


@dataclass
class Candidate:
    name: str
    data: bytes
    policy: Policy
    recent_sizes: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------

# The standard antivirus test string, assembled at runtime so that this source file itself is
# not flagged by antivirus software on a developer's laptop.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*").encode(
    "ascii"
)


def luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        n = int(char)
        if index % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_sa_id(candidate: str) -> bool:
    """A 13-digit South African ID: valid date of birth, citizenship digit, Luhn check digit."""
    if len(candidate) != 13 or not candidate.isdigit():
        return False
    month, day = int(candidate[2:4]), int(candidate[4:6])
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    return candidate[10] in "01" and luhn_ok(candidate)


def fake_sa_id(rng: Random) -> str:
    """A syntactically valid but fictitious ID number (used for decoy records)."""
    while True:
        body = (
            f"{rng.randint(60, 99):02d}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
            f"{rng.randint(0, 9999):04d}0{rng.choice('89')}"
        )
        for check in "0123456789":
            if luhn_ok(body + check):
                return body + check


def detect_kind(data: bytes) -> str:
    """Identify a file by its bytes."""
    head = data[:8]
    if data[:2] == b"MZ" and len(data) > 0x40:
        offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[offset : offset + 4] == b"PE\x00\x00":
            return "executable"
    if head[:4] == b"\x7fELF" or head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "executable"
    if head[:2] == b"#!":
        return "script"
    if head[:5] == b"%PDF-":
        return "pdf"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    sample = data[:8192]
    if b"\x00" in sample:
        return "binary"
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character may simply be cut by the 8 KB sample boundary.
        if exc.start < len(sample) - 4:
            return "binary"
    return "text"


_EXPECTED_KIND = {".csv": "text", ".txt": "text", ".pdf": "pdf", ".xlsx": "zip", ".docx": "zip"}
_NEVER_ALLOWED = {"executable", "script", "ole", "gzip"}


# ---------------------------------------------------------------------------------------------
# Antivirus (ClamAV daemon client)
# ---------------------------------------------------------------------------------------------


class ScannerUnavailable(Exception):
    """The scanner could not be reached or gave an unusable answer."""


class ClamdScanner:
    """Minimal client for clamd's INSTREAM protocol (TCP). Returns a signature name or None."""

    def __init__(self, host: str, port: int = 3310, timeout: float = 30.0) -> None:
        self.host, self.port, self.timeout = host, port, timeout

    def scan(self, data: bytes) -> str | None:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.sendall(b"zINSTREAM\x00")
                for start in range(0, len(data), 64 * 1024):
                    chunk = data[start : start + 64 * 1024]
                    sock.sendall(struct.pack("!I", len(chunk)) + chunk)
                sock.sendall(struct.pack("!I", 0))
                reply = b""
                while not reply.endswith(b"\x00") and len(reply) < 4096:
                    part = sock.recv(1024)
                    if not part:
                        break
                    reply += part
        except OSError as exc:
            raise ScannerUnavailable("antivirus daemon unreachable") from exc
        text = reply.rstrip(b"\x00\n").decode("utf-8", "replace")
        if text.endswith("OK"):
            return None
        if text.endswith("FOUND"):
            return text.removeprefix("stream: ").removesuffix(" FOUND")
        raise ScannerUnavailable("antivirus daemon returned an error")


Scanner = Callable[[bytes], "str | None"]

# ---------------------------------------------------------------------------------------------
# Inspectors
# ---------------------------------------------------------------------------------------------


def check_size(c: Candidate) -> list[Finding]:
    if len(c.data) == 0:
        return [Finding("empty_file", Severity.BLOCK, "File is empty.")]
    if len(c.data) > c.policy.max_bytes:
        return [
            Finding("too_large", Severity.BLOCK, "File exceeds the size limit for this policy.")
        ]
    return []


def check_type(c: Candidate) -> list[Finding]:
    ext = Path(c.name).suffix.lower()
    if ext not in c.policy.allowed_extensions:
        return [Finding("extension_not_allowed", Severity.BLOCK, "File extension is not allowed.")]
    kind = detect_kind(c.data)
    if kind in _NEVER_ALLOWED:
        return [Finding("dangerous_content_type", Severity.BLOCK, f"Content looks like {kind}.")]
    if _EXPECTED_KIND.get(ext) != kind:
        return [
            Finding(
                "type_mismatch",
                Severity.BLOCK,
                f"Extension {ext} does not match the content ({kind}).",
            )
        ]
    return []


def check_signatures(c: Candidate, scanner: Scanner | None) -> list[Finding]:
    findings: list[Finding] = []
    if EICAR in c.data:
        findings.append(Finding("malware_test_signature", Severity.BLOCK, "Antivirus test file."))
    if scanner is not None:
        try:
            hit = scanner(c.data)
        except ScannerUnavailable:
            return [
                *findings,
                Finding("scanner_unavailable", Severity.BLOCK, "Scanner down: failing closed."),
            ]
        if hit:
            findings.append(Finding("malware_detected", Severity.BLOCK, f"Detected: {hit}."))
    return findings


_ACTIVE_PARTS = ("vbaproject.bin", "activex", "oleobject", "macrosheets", "embeddings/")


def check_archive(c: Candidate) -> list[Finding]:
    if detect_kind(c.data) != "zip":
        return []
    findings: list[Finding] = []
    try:
        archive = zipfile.ZipFile(io.BytesIO(c.data))
    except zipfile.BadZipFile:
        return [Finding("corrupt_archive", Severity.BLOCK, "Archive cannot be read.")]
    infos = archive.infolist()
    if len(infos) > 1000:
        findings.append(Finding("archive_too_many_entries", Severity.BLOCK, "Too many entries."))
    total = sum(i.file_size for i in infos)
    if total > 200 * 1024 * 1024:
        findings.append(Finding("archive_bomb", Severity.BLOCK, "Expands to more than 200 MB."))
    external = 0
    for info in infos:
        lowered = info.filename.lower()
        if info.flag_bits & 0x1:
            findings.append(Finding("encrypted_archive", Severity.BLOCK, "Encrypted entries."))
            break
        if info.compress_size and info.file_size / info.compress_size > 200:
            findings.append(Finding("archive_bomb", Severity.BLOCK, "Extreme compression ratio."))
            break
        if lowered.startswith("/") or ".." in lowered.split("/"):
            findings.append(Finding("archive_path_traversal", Severity.BLOCK, "Unsafe path."))
            break
        if any(part in lowered for part in _ACTIVE_PARTS):
            findings.append(
                Finding("active_content", Severity.BLOCK, "Macros or embedded objects.")
            )
            break
        if lowered.endswith(".rels") and info.file_size < 5 * 1024 * 1024:
            external += archive.read(info).lower().count(b'targetmode="external"')
    if external:
        findings.append(Finding("external_links", Severity.WARN, f"{external} external link(s)."))
    return findings


def check_pdf(c: Candidate) -> list[Finding]:
    if detect_kind(c.data) != "pdf":
        return []
    findings: list[Finding] = []
    if any(tag in c.data for tag in (b"/JavaScript", b"/JS", b"/Launch")):
        findings.append(Finding("pdf_active_content", Severity.BLOCK, "PDF runs code or programs."))
    if any(tag in c.data for tag in (b"/OpenAction", b"/EmbeddedFile", b"/AA")):
        findings.append(Finding("pdf_auto_action", Severity.WARN, "PDF has automatic actions."))
    return findings


_NUMBERISH = re.compile(r"^[+-]?\d[\d .\-()]*$")
_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "string": lambda v: True,
    "int": lambda v: re.fullmatch(r"\d+", v) is not None,
    "decimal": lambda v: re.fullmatch(r"-?\d+(\.\d{1,2})?", v) is not None,
    "email": lambda v: re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v) is not None,
    "sa_id": is_sa_id,
}


def _valid_date(value: str) -> bool:
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) is not None


def _cell_ok(column: Column, value: str) -> bool:
    if column.type == "date":
        return _valid_date(value)
    if column.type == "regex":
        return column.pattern is not None and re.fullmatch(column.pattern, value) is not None
    return _VALIDATORS[column.type](value)


def _parse_csv(c: Candidate) -> tuple[list[str], list[list[str]]] | None:
    try:
        text = c.data.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except (UnicodeDecodeError, csv.Error):
        return None
    return (rows[0], rows[1:]) if rows else ([], [])


def check_csv(c: Candidate) -> list[Finding]:
    if Path(c.name).suffix.lower() != ".csv" or detect_kind(c.data) != "text":
        return []
    parsed = _parse_csv(c)
    if parsed is None:
        return [Finding("csv_malformed", Severity.BLOCK, "CSV cannot be parsed.")]
    header, rows = parsed
    expected = [col.name for col in c.policy.columns]
    findings: list[Finding] = []
    if set(header) - set(expected):
        findings.append(
            Finding("schema_unexpected_column", Severity.BLOCK, "Columns not in the policy.")
        )
    if set(expected) - set(header):
        findings.append(
            Finding("schema_missing_column", Severity.BLOCK, "Required column missing.")
        )
    if findings:
        return findings
    if len(rows) > c.policy.max_rows:
        return [Finding("too_many_rows", Severity.BLOCK, "Too many rows.")]
    by_name = {col.name: col for col in c.policy.columns}
    bad_width = bad_value = injected = 0
    for row in rows:
        if len(row) != len(header):
            bad_width += 1
            continue
        for name, value in zip(header, row, strict=True):
            if not _cell_ok(by_name[name], value):
                bad_value += 1
            stripped = value.lstrip()
            if stripped[:1] in ("=", "+", "-", "@", "\t", "\r") and not _NUMBERISH.match(stripped):
                injected += 1
    if bad_width:
        findings.append(Finding("csv_ragged_rows", Severity.BLOCK, f"{bad_width} ragged row(s)."))
    if bad_value:
        findings.append(
            Finding(
                "schema_invalid_value", Severity.BLOCK, f"{bad_value} value(s) fail validation."
            )
        )
    if injected:
        findings.append(
            Finding("formula_injection", Severity.BLOCK, f"{injected} cell(s) look like formulas.")
        )
    return findings


_LONG_DIGITS = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def check_personal_data(c: Candidate) -> list[Finding]:
    """Spot ID and card numbers where they do not belong. Reports counts only."""
    if detect_kind(c.data) != "text":
        return []
    allowed_cols = set(c.policy.allow_sa_id_columns)
    header: list[str] = []
    cells: list[tuple[str, str]] = []
    if Path(c.name).suffix.lower() == ".csv":
        parsed = _parse_csv(c)
        if parsed is None:
            return []
        header, rows = parsed
        for row in rows:
            cells.extend(zip(header, row, strict=False))
    else:
        cells = [("", c.data.decode("utf-8", "replace"))]
    sa_ids = cards = 0
    for column, value in cells:
        for match in _LONG_DIGITS.finditer(value):
            digits = re.sub(r"[ -]", "", match.group())
            if len(digits) == 13 and is_sa_id(digits):
                if column not in allowed_cols:
                    sa_ids += 1
            elif 13 <= len(digits) <= 19 and luhn_ok(digits):
                cards += 1
    findings: list[Finding] = []
    if cards:
        findings.append(
            Finding("card_number_present", Severity.BLOCK, f"{cards} payment card number(s).")
        )
    if sa_ids:
        findings.append(
            Finding(
                "unexpected_id_numbers",
                Severity.WARN,
                f"{sa_ids} ID number(s) outside allowed columns.",
            )
        )
    return findings


def check_size_anomaly(c: Candidate) -> list[Finding]:
    if len(c.recent_sizes) < 5:
        return []
    median = statistics.median(c.recent_sizes)
    if median and (len(c.data) > median * 5 or len(c.data) < median / 5):
        return [
            Finding("size_anomaly", Severity.WARN, "Size is far from the usual for this policy.")
        ]
    return []


def inspect(candidate: Candidate, scanner: Scanner | None = None) -> list[Finding]:
    """Run every inspector. Size and type come first: later checks assume sane input."""
    findings = check_size(candidate)
    findings += check_type(candidate)
    if any(f.severity is Severity.BLOCK for f in findings):
        return findings
    findings += check_signatures(candidate, scanner)
    findings += check_archive(candidate)
    findings += check_pdf(candidate)
    findings += check_csv(candidate)
    findings += check_personal_data(candidate)
    findings += check_size_anomaly(candidate)
    return findings
