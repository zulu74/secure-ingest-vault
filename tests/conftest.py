"""Shared fixtures. Scrypt cost is lowered so the suite is fast; production keeps the default."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

import pytest

from vault.bootstrap import Layout, build_gate, build_pipeline, init_keys, required_key_ids
from vault.keys import PrivateKeyStore

PASSPHRASE = "test-passphrase-123456"
SCRYPT_N = 2**12
HEADER = "employee_id,full_name,sa_id,gross_pay,pay_date\n"
GOOD_ROW = "1,Thabo Mokoena,6810281033098,25000.00,2026-11-25\n"
REPO = Path(__file__).resolve().parent.parent


def payroll_csv(rows: int = 1) -> bytes:
    body = "".join(
        f"{i},Employee Number{i},6810281033098,{20000 + i}.00,2026-11-25\n" for i in range(rows)
    )
    return (HEADER + body).encode()


@dataclass
class Env:
    layout: Layout
    store: PrivateKeyStore

    def pipeline(self, **kw):
        return build_pipeline(self.layout, scrypt_n=SCRYPT_N, **kw)

    def gate(self, grants, **kw):
        return build_gate(self.layout, PASSPHRASE, grants, scrypt_n=SCRYPT_N, **kw)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    policies = tmp_path / "policies"
    shutil.copytree(REPO / "policies", policies)
    layout = Layout(tmp_path / "data", tmp_path / "keys", policies)
    store = PrivateKeyStore(layout.priv, layout.pub, PASSPHRASE, scrypt_n=SCRYPT_N)
    init_keys(store, required_key_ids(policies))
    return Env(layout, store)
