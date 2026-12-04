"""The quarantine pipeline.

    submit -> QUARANTINED -> inspect -+-> REJECTED   (sealed forensic copy, plaintext deleted)
                                      +-> HELD       (sealed; a second person must release it)
                                      +-> backup (write-once, encrypted) -> PROMOTED (encrypted)

Rules the code enforces:

* Plaintext exists only in `quarantine/` (put it on tmpfs) and is deleted after inspection, in
  every outcome.
* The ingest worker holds PUBLIC keys only. It can seal data but cannot read anything back.
* Nothing is promoted unless the backup was written first.
* A held file needs a different person to release it (four-eyes rule).
* Every step is written to the tamper-evident audit log.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vault import crypto
from vault.audit import AuditLog
from vault.fsutil import private_dir, shred_file, valid_item_id, write_new
from vault.inspection import Candidate, Finding, PolicyStore, Scanner, Severity, inspect
from vault.keys import PrivateKeyStore, PublicKeyring

QUARANTINED = "quarantined"
REJECTED = "rejected"
HELD = "held"
PROMOTED = "promoted"

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


@dataclass
class Item:
    id: str
    original_name: str
    sha256: str
    size: int
    submitter: str
    policy: str
    classification: str
    key_id: str
    backup_key_id: str
    state: str
    findings: list[dict[str, str]] = field(default_factory=list)
    created: str = ""
    updated: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


class Pipeline:
    def __init__(
        self,
        data_dir: Path,
        policies: PolicyStore,
        public: PublicKeyring,
        audit: AuditLog,
        *,
        hold_store: PrivateKeyStore | None = None,
        scanner: Scanner | None = None,
        reviewers: set[str] | None = None,
        hold_key: str = "hold-v1",
        forensics_key: str = "forensics-v1",
    ) -> None:
        self.root = private_dir(Path(data_dir))
        self.policies = policies
        self.public = public
        self.audit = audit
        self.hold_store = hold_store
        self.scanner = scanner
        self.reviewers = reviewers
        self.hold_key, self.forensics_key = hold_key, forensics_key
        for name in (
            "quarantine",
            "backup",
            "promoted",
            "held",
            "forensics",
            "manifests",
            "baseline",
        ):
            private_dir(self.root / name)

    # -- paths and manifests -------------------------------------------------------------------

    def _p(self, folder: str, item_id: str, suffix: str) -> Path:
        return self.root / folder / f"{valid_item_id(item_id)}{suffix}"

    def _save(self, item: Item) -> None:
        item.updated = _now()
        path = self._p("manifests", item.id, ".json")
        tmp = path.with_suffix(".tmp")
        tmp.write_text(item.to_json(), encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(path)

    def get(self, item_id: str) -> Item:
        path = self._p("manifests", item_id, ".json")
        try:
            return Item(**json.loads(path.read_text(encoding="utf-8")))
        except FileNotFoundError as exc:
            raise KeyError("no such item") from exc

    def list_items(self) -> list[Item]:
        return [
            Item(**json.loads(p.read_text(encoding="utf-8")))
            for p in sorted((self.root / "manifests").glob("*.json"))
        ]

    # -- baseline (recent sizes, for anomaly detection) ----------------------------------------

    def _baseline_path(self, policy: str) -> Path:
        return self.root / "baseline" / f"{policy}.json"

    def _recent_sizes(self, policy: str) -> list[int]:
        try:
            return list(json.loads(self._baseline_path(policy).read_text(encoding="utf-8")))
        except FileNotFoundError:
            return []

    def _record_size(self, policy: str, size: int) -> None:
        sizes = (self._recent_sizes(policy) + [size])[-50:]
        self._baseline_path(policy).write_text(json.dumps(sizes), encoding="utf-8")

    # -- sealing -------------------------------------------------------------------------------

    def _seal(self, data: bytes, key_id: str, item_id: str, purpose: str) -> bytes:
        return crypto.encrypt(data, self.public.get(key_id), record_id=item_id, purpose=purpose)

    # -- steps ---------------------------------------------------------------------------------

    def submit(self, name: str, data: bytes, submitter: str, policy_name: str) -> Item:
        """Put a file into quarantine. Nothing is trusted yet."""
        policy = self.policies.get(policy_name)
        item_id = uuid.uuid4().hex
        safe_name = _SAFE_NAME.sub("_", Path(name).name)[:120] or "unnamed"
        item = Item(
            id=item_id,
            original_name=safe_name,
            sha256=_sha256(data),
            size=len(data),
            submitter=submitter,
            policy=policy.name,
            classification=policy.classification,
            key_id=policy.key_id,
            backup_key_id=policy.backup_key,
            state=QUARANTINED,
            created=_now(),
        )
        write_new(self._p("quarantine", item_id, ".raw"), data, mode=0o600)
        self._save(item)
        self.audit.append(
            submitter,
            "received",
            item_id,
            {"sha256": item.sha256, "size": item.size, "policy": policy.name},
        )
        return item

    def process(self, item_id: str) -> Item:
        """Inspect a quarantined file and move it to its next state."""
        item = self.get(item_id)
        if item.state != QUARANTINED:
            raise ValueError(f"item is {item.state}, not quarantined")
        raw_path = self._p("quarantine", item_id, ".raw")
        data = raw_path.read_bytes()
        policy = self.policies.get(item.policy)
        candidate = Candidate(item.original_name, data, policy, self._recent_sizes(policy.name))
        findings = inspect(candidate, self.scanner)
        item.findings = [f.to_dict() for f in findings]
        codes = [f.code for f in findings]
        try:
            if any(f.severity is Severity.BLOCK for f in findings):
                return self._reject(item, data, raw_path, codes)
            if any(f.severity is Severity.WARN for f in findings):
                return self._hold(item, data, raw_path, codes)
            return self._promote(item, data, raw_path)
        except BaseException:
            # Never leave plaintext behind if something fails half way.
            if raw_path.exists():
                shred_file(raw_path)
            raise

    def ingest(self, name: str, data: bytes, submitter: str, policy_name: str) -> Item:
        return self.process(self.submit(name, data, submitter, policy_name).id)

    def _reject(self, item: Item, data: bytes, raw_path: Path, codes: list[str]) -> Item:
        sealed = self._seal(data, self.forensics_key, item.id, "forensics")
        write_new(self._p("forensics", item.id, ".siv"), sealed)
        shred_file(raw_path)
        item.state = REJECTED
        self._save(item)
        self.audit.append("pipeline", "rejected", item.id, {"codes": codes})
        return item

    def _hold(self, item: Item, data: bytes, raw_path: Path, codes: list[str]) -> Item:
        sealed = self._seal(data, self.hold_key, item.id, "held")
        write_new(self._p("held", item.id, ".siv"), sealed)
        shred_file(raw_path)
        item.state = HELD
        self._save(item)
        self.audit.append("pipeline", "held", item.id, {"codes": codes})
        return item

    def _promote(self, item: Item, data: bytes, raw_path: Path | None) -> Item:
        # Backup FIRST. If it fails, nothing is promoted.
        backup = self._seal(data, item.backup_key_id, item.id, "backup")
        backup_path = self._p("backup", item.id, ".siv")
        write_new(backup_path, backup, mode=0o400)
        self.audit.append("pipeline", "backed_up", item.id, {"key": item.backup_key_id})
        promoted = self._seal(data, item.key_id, item.id, "promoted")
        write_new(self._p("promoted", item.id, ".siv"), promoted, mode=0o400)
        if raw_path is not None and raw_path.exists():
            shred_file(raw_path)
        self._record_size(item.policy, item.size)
        item.state = PROMOTED
        self._save(item)
        self.audit.append("pipeline", "promoted", item.id, {"key": item.key_id})
        return item

    def release(self, item_id: str, reviewer: str) -> Item:
        """A second person releases a held file. Blocking checks run again."""
        item = self.get(item_id)
        if item.state != HELD:
            raise ValueError(f"item is {item.state}, not held")
        if reviewer == item.submitter:
            self.audit.append(reviewer, "release_denied", item_id, {"reason": "same person"})
            raise PermissionError("the submitter cannot release their own file")
        if self.reviewers is not None and reviewer not in self.reviewers:
            self.audit.append(reviewer, "release_denied", item_id, {"reason": "not a reviewer"})
            raise PermissionError("not an authorised reviewer")
        if self.hold_store is None:
            raise RuntimeError("this process has no hold key; run release on the review worker")
        held_path = self._p("held", item_id, ".siv")
        data = crypto.decrypt(
            held_path.read_bytes(),
            self.hold_store.load(self.hold_key),
            record_id=item_id,
            purpose="held",
        )
        policy = self.policies.get(item.policy)
        findings = inspect(Candidate(item.original_name, data, policy), self.scanner)
        blocking = [f for f in findings if f.severity is Severity.BLOCK]
        self.audit.append(reviewer, "released", item_id, {"submitter": item.submitter})
        if blocking:
            item.findings = [f.to_dict() for f in findings]
            item.state = REJECTED
            self._save(item)
            self.audit.append(
                "pipeline", "rejected", item_id, {"codes": [f.code for f in blocking]}
            )
            return item
        return self._promote(item, data, None)

    def reject_held(self, item_id: str, reviewer: str) -> Item:
        item = self.get(item_id)
        if item.state != HELD:
            raise ValueError(f"item is {item.state}, not held")
        item.state = REJECTED
        self._save(item)
        self.audit.append(reviewer, "rejected_by_reviewer", item_id, {})
        return item


def summarise(findings: list[Finding]) -> dict[str, Any]:
    return {"count": len(findings), "codes": sorted({f.code for f in findings})}
