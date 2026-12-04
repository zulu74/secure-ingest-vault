"""A self-contained demonstration: good files, bad files, then a simulated break-in.

Run with `vault demo`. Everything happens in a temporary folder that is deleted afterwards.
The demo checks its own claims and exits non-zero if the vault ever behaves differently.
"""

from __future__ import annotations

import contextlib
import json
import tempfile
from pathlib import Path

from vault.bootstrap import (
    Layout,
    build_gate,
    build_pipeline,
    ensure_secret,
    init_keys,
    required_key_ids,
)
from vault.canary import plant
from vault.crypto import DecryptionError
from vault.gate import AccessDenied, CanaryRegistry, RateLimited, TokenBucket
from vault.inspection import EICAR
from vault.keys import PrivateKeyStore

# A throwaway passphrase for the temporary demo vault only.
PASSPHRASE = "demo-passphrase-not-for-real-use"  # noqa: S105  # nosec B105

POLICIES = {
    "hr_payroll": {
        "name": "hr_payroll",
        "classification": "hr",
        "key_id": "hr-v1",
        "allowed_extensions": [".csv"],
        "max_bytes": 5_000_000,
        "allow_sa_id_columns": ["sa_id"],
        "columns": [
            {"name": "employee_id", "type": "int"},
            {"name": "full_name", "type": "string"},
            {"name": "sa_id", "type": "sa_id"},
            {"name": "gross_pay", "type": "decimal"},
            {"name": "pay_date", "type": "date"},
        ],
    }
}

HEADER = "employee_id,full_name,sa_id,gross_pay,pay_date\n"
GOOD = HEADER + "1,Thabo Mokoena,6810281033098,25000.00,2026-11-25\n"


def _payroll(rows: int) -> bytes:
    lines = [f"{i},Employee Number{i},6810281033098,{20000 + i}.00,2026-11-25" for i in range(rows)]
    return (HEADER + "\n".join(lines) + "\n").encode()


class _Checker:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def expect(self, condition: bool, message: str) -> None:
        print(f"  {'PASS' if condition else 'FAIL'}  {message}")
        if not condition:
            self.failures.append(message)


def main() -> int:
    check = _Checker()
    alerts: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        policy_dir = root / "policies"
        policy_dir.mkdir()
        for name, policy in POLICIES.items():
            (policy_dir / f"{name}.json").write_text(json.dumps(policy))
        layout = Layout(root / "data", root / "keys", policy_dir)

        print("\n== 1. Set up: keys live apart from data; the ingest worker gets PUBLIC keys only")
        store = PrivateKeyStore(layout.priv, layout.pub, PASSPHRASE)
        init_keys(store, required_key_ids(policy_dir))
        ensure_secret(layout.key_dir / "canary.key")
        ingest = build_pipeline(layout)  # no passphrase: cannot decrypt anything

        print("\n== 2. Good and bad files arrive")
        ok = ingest.ingest("payroll_nov.csv", GOOD.encode(), "alice", "hr_payroll")
        check.expect(ok.state == "promoted", "a clean payroll file is backed up, then promoted")

        bad = ingest.ingest("payroll_dec.csv", EICAR, "mallory", "hr_payroll")
        check.expect(bad.state == "rejected", "a malware test file is rejected")

        formula = HEADER + "2,\"=cmd|' /C calc'!A0\",6810281033098,100.00,2026-11-25\n"
        inj = ingest.ingest("payroll_x.csv", formula.encode(), "mallory", "hr_payroll")
        check.expect(inj.state == "rejected", "a spreadsheet formula-injection attempt is rejected")

        extra = "employee_id,full_name,sa_id,gross_pay,pay_date,bank_account\n"
        leak = ingest.ingest("payroll_y.csv", extra.encode(), "mallory", "hr_payroll")
        check.expect(leak.state == "rejected", "an unexpected extra column is rejected")

        for _ in range(5):
            ingest.ingest("normal.csv", _payroll(10), "alice", "hr_payroll")
        odd = ingest.ingest("huge.csv", _payroll(400), "alice", "hr_payroll")
        check.expect(odd.state == "held", "a file 10x bigger than usual is held for review")

        print("\n== 3. Four-eyes release of the held file")
        reviewer_pipeline = build_pipeline(layout, passphrase=PASSPHRASE)
        try:
            reviewer_pipeline.release(odd.id, "alice")
            self_release = True
        except PermissionError:
            self_release = False
        check.expect(not self_release, "the submitter cannot release their own file")
        released = reviewer_pipeline.release(odd.id, "bob")
        check.expect(released.state == "promoted", "a second person can release it")

        print("\n== 4. BREACH: an attacker copies the whole data directory")
        stolen = b"".join(p.read_bytes() for p in layout.data_dir.rglob("*.siv"))
        check.expect(
            b"Mokoena" not in stolen, "no employee name appears anywhere in the stolen files"
        )
        check.expect(b"6810281033098" not in stolen, "no ID number appears anywhere either")
        check.expect(
            not list((layout.data_dir / "quarantine").iterdir()), "no plaintext left in quarantine"
        )

        print("\n== 5. BREACH: the attacker also steals the key directory, but not the passphrase")
        try:
            PrivateKeyStore(layout.priv, layout.pub, "attacker-guess-1234").load("hr-v1")
            unlocked = True
        except DecryptionError:
            unlocked = False
        check.expect(not unlocked, "private keys stay locked without the passphrase")
        try:
            ingest_only_read = ingest.hold_store is None
        except AttributeError:
            ingest_only_read = False
        check.expect(ingest_only_read, "a compromised ingest worker holds no decryption key")

        print(
            "\n== 6. BREACH: the attacker gets a foothold on the app and tries to read everything"
        )
        registry = CanaryRegistry(
            layout.key_dir / "canaries.json", ensure_secret(layout.key_dir / "canary.key")
        )
        decoy = plant(ingest, registry, "hr_payroll", "payroll_archive_2025.csv", seed=7)
        gate = build_gate(
            layout,
            PASSPHRASE,
            {"svc-hr": {"hr"}},
            limiter=TokenBucket(capacity=5, per_minute=5),
            alert=alerts.append,
        )
        check.expect(
            gate.read("svc-hr", ok.id, "monthly payroll run").startswith(b"employee_id"),
            "legitimate, audited read of one record works",
        )
        with contextlib.suppress(AccessDenied, RateLimited):
            gate.read("svc-hr", decoy.id, "browsing")
        check.expect(any("decoy" in a for a in alerts), "reading the decoy record raises an alert")
        limited = False
        for item in ingest.list_items():
            try:
                gate.read("svc-hr", item.id, "bulk export")
            except RateLimited:
                limited = True
                break
            except AccessDenied:
                continue
        check.expect(limited, "bulk reading is rate-limited and alerts")

        print("\n== 7. The audit trail")
        verdict = ingest.audit.verify()
        check.expect(verdict.ok, f"audit log verifies ({verdict.entries} entries)")
        lines = layout.audit_path.read_text().splitlines()
        forged = lines[0].replace('"action": "received"', '"action": "approved"')
        check.expect(forged != lines[0], "(the demo really changed the first audit entry)")
        layout.audit_path.write_text("\n".join([forged, *lines[1:]]) + "\n")
        check.expect(not ingest.audit.verify().ok, "editing one entry is detected")

        print("\n== 8. Crypto-shredding: destroy the HR key")
        store.destroy("hr-v1")
        try:
            gate.read("svc-hr", ok.id, "after shred")
            readable = True
        except (DecryptionError, AccessDenied, RateLimited):
            readable = False
        check.expect(not readable, "HR records are now permanently unreadable")

    print(f"\n{'ALL CHECKS PASSED' if not check.failures else 'FAILURES: ' + str(check.failures)}")
    return 1 if check.failures else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
