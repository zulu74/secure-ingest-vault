import pytest
from conftest import GOOD_ROW, HEADER

from vault.canary import decoy_csv, plant
from vault.crypto import DecryptionError
from vault.gate import AccessDenied, CanaryRegistry, RateLimited, TokenBucket

GOOD = (HEADER + GOOD_ROW).encode()


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def item(env):
    return env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")


def test_granted_person_can_read_one_record(env, item):
    gate = env.gate({"bob": {"hr"}})
    assert gate.read("bob", item.id, "monthly payroll run") == GOOD
    assert env.pipeline().audit.entries()[-1]["action"] == "read"


def test_people_without_a_grant_are_denied(env, item):
    gate = env.gate({"bob": {"finance"}})
    for person in ("bob", "nobody"):
        with pytest.raises(AccessDenied):
            gate.read(person, item.id, "why not")
    assert "read_denied" in [e["action"] for e in env.pipeline().audit.entries()]


def test_a_purpose_is_required(env, item):
    with pytest.raises(AccessDenied):
        env.gate({"bob": {"hr"}}).read("bob", item.id, "   ")


def test_unknown_and_unpromoted_records_are_denied_identically(env):
    gate = env.gate({"bob": {"hr"}})
    with pytest.raises(AccessDenied, match="not available"):
        gate.read("bob", "0" * 32, "x")
    rejected = env.pipeline().ingest("bad.csv", b"", "mallory", "hr_payroll")
    with pytest.raises(AccessDenied, match="not available"):
        gate.read("bob", rejected.id, "x")


def test_bad_ids_are_refused(env):
    with pytest.raises(ValueError):
        env.gate({"bob": {"hr"}}).read("bob", "../../etc/passwd", "x")


def test_rate_limit_stops_bulk_export_and_refills(env, item):
    clock, alerts = Clock(), []
    gate = env.gate({"bob": {"hr"}}, limiter=TokenBucket(3, 6, clock), alert=alerts.append)
    for _ in range(3):
        gate.read("bob", item.id, "read")
    with pytest.raises(RateLimited):
        gate.read("bob", item.id, "read")
    assert alerts and "rate limit" in alerts[0]
    clock.now += 10  # 6 per minute = one token per 10 seconds
    gate.read("bob", item.id, "read")


def test_rate_limits_are_per_person(env, item):
    gate = env.gate({"a": {"hr"}, "b": {"hr"}}, limiter=TokenBucket(1, 1, Clock()))
    gate.read("a", item.id, "x")
    gate.read("b", item.id, "x")
    with pytest.raises(RateLimited):
        gate.read("a", item.id, "x")


def test_decoy_record_raises_an_alert_but_looks_normal(env):
    alerts = []
    pipeline = env.pipeline()
    registry = CanaryRegistry(env.layout.key_dir / "canaries.json", b"c" * 32)
    decoy = plant(pipeline, registry, "hr_payroll", "archive.csv", seed=1)
    real = pipeline.ingest("pay.csv", GOOD, "alice", "hr_payroll")
    gate = env.gate({"bob": {"hr"}}, alert=alerts.append)
    gate.canaries = registry
    assert gate.read("bob", decoy.id, "browsing").startswith(b"employee_id")
    assert any("decoy" in a for a in alerts)
    assert "CANARY_TRIGGERED" in [e["action"] for e in pipeline.audit.entries()]
    alerts.clear()
    gate.read("bob", real.id, "real work")
    assert alerts == []


def test_canary_registry_stores_only_hashes(tmp_path):
    registry = CanaryRegistry(tmp_path / "c.json", b"s" * 32)
    registry.add("a" * 32)
    assert "a" * 32 not in (tmp_path / "c.json").read_text()
    assert registry.is_canary("a" * 32) and not registry.is_canary("b" * 32)


def test_decoys_are_valid_and_deterministic_with_a_seed(env):
    policy = env.pipeline().policies.get("hr_payroll")
    assert decoy_csv(policy, 5, seed=3) == decoy_csv(policy, 5, seed=3)
    assert decoy_csv(policy, 5, seed=3).startswith(b"employee_id,full_name")


def test_shredding_the_key_makes_records_unreadable(env, item):
    gate = env.gate({"bob": {"hr"}})
    env.store.destroy("hr-v1")
    with pytest.raises(DecryptionError):
        gate.read("bob", item.id, "after shred")
