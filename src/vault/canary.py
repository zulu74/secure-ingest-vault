"""Decoy records (canaries).

Decoys are made and stored exactly like real records, so an intruder browsing the data cannot
tell them apart. Nothing legitimate ever reads them, so any read through the gate is a strong,
low-noise sign that someone is exploring. See DecryptGate.
"""

from __future__ import annotations

from datetime import date, timedelta
from io import StringIO
from random import Random

from vault.gate import CanaryRegistry
from vault.inspection import Policy, fake_sa_id
from vault.pipeline import Item, Pipeline

_FIRST = ("Thabo", "Naledi", "Sipho", "Lerato", "Kagiso", "Ayanda", "Zanele", "Pieter", "Anele")
_LAST = ("Mokoena", "Dlamini", "Naidoo", "van Wyk", "Khumalo", "Botha", "Sithole", "Pillay")


def _value(rng: Random, column_type: str, name: str, row: int) -> str:
    if column_type == "sa_id":
        return fake_sa_id(rng)
    if column_type == "int":
        return str(rng.randint(1000, 99999))
    if column_type == "decimal":
        return f"{rng.randint(8_000, 95_000)}.{rng.randint(0, 99):02d}"
    if column_type == "date":
        return (date(2025, 1, 1) + timedelta(days=rng.randint(0, 700))).isoformat()
    if column_type == "email":
        return f"decoy{row}.{rng.randint(100, 999)}@example.invalid"
    if "name" in name:
        return f"{rng.choice(_FIRST)} {rng.choice(_LAST)}"
    return f"DECOY-{rng.randint(10_000, 99_999)}"


def decoy_csv(policy: Policy, rows: int = 25, seed: int | None = None) -> bytes:
    # Decoy data is not a secret, so a seedable (non-cryptographic) generator is deliberate.
    rng = Random(seed)  # noqa: S311  # nosec B311
    out = StringIO()
    out.write(",".join(c.name for c in policy.columns) + "\n")
    for row in range(rows):
        out.write(",".join(_value(rng, c.type, c.name, row) for c in policy.columns) + "\n")
    return out.getvalue().encode("utf-8")


def plant(
    pipeline: Pipeline,
    registry: CanaryRegistry,
    policy_name: str,
    name: str,
    *,
    seed: int | None = None,
) -> Item:
    """Create one decoy record that goes through the real pipeline, then register it."""
    policy = pipeline.policies.get(policy_name)
    item = pipeline.ingest(name, decoy_csv(policy, seed=seed), "canary-planter", policy_name)
    if item.state != "promoted":
        raise RuntimeError("decoy did not pass inspection; check the policy")
    registry.add(item.id)
    return item
