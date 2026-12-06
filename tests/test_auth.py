import json

import pytest
from conftest import PASSPHRASE, payroll_csv

from vault.auth import (
    AuthError,
    AuthPolicy,
    AuthResult,
    Directory,
    Locked,
    NotAuthorised,
    SessionExpired,
    SessionManager,
    StepUpRequired,
)
from vault.bootstrap import build_pipeline
from vault.gate import AccessDenied
from vault.secure_ops import SecureOps

OK = AuthResult("alice", True)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def audit(env):
    return build_pipeline(env.layout).audit


@pytest.fixture
def sm(audit, clock):
    return SessionManager(AuthPolicy(), audit, clock)


def actions(audit):
    return [json.loads(line)["action"] for line in audit.path.read_text().splitlines()]


def test_login_and_touch(sm):
    token = sm.login(OK)
    assert sm.touch(token) == "alice"


def test_idle_timeout_ends_session(sm, clock):
    token = sm.login(OK)
    clock.advance(121)
    with pytest.raises(SessionExpired):
        sm.touch(token)
    assert sm.active_sessions() == 0


def test_activity_keeps_session_alive_until_absolute_limit(audit, clock):
    sm = SessionManager(AuthPolicy(absolute_timeout=600), audit, clock)
    token = sm.login(OK)
    for _ in range(5):
        clock.advance(100)
        sm.touch(token)
    clock.advance(100)  # 600s total is still allowed
    sm.touch(token)
    clock.advance(1)
    with pytest.raises(SessionExpired):
        sm.touch(token)


def test_unknown_token_rejected(sm):
    with pytest.raises(SessionExpired):
        sm.touch("not-a-token")


def test_step_up_window(sm, clock):
    token = sm.login(OK)
    assert sm.require_fresh(token, "read") == "alice"
    clock.advance(30)
    sm.touch(token)
    clock.advance(40)  # 70s since verification, but not idle
    with pytest.raises(StepUpRequired):
        sm.require_fresh(token, "read")
    sm.step_up(token, OK)
    assert sm.require_fresh(token, "read") == "alice"


def test_step_up_by_other_user_rejected(sm):
    token = sm.login(OK)
    with pytest.raises(AuthError):
        sm.step_up(token, AuthResult("mallory", True))


def test_user_verification_required(sm):
    with pytest.raises(AuthError):
        sm.login(AuthResult("alice", False))
    token = sm.login(OK)
    with pytest.raises(AuthError):
        sm.step_up(token, AuthResult("alice", False))


def test_user_verification_can_be_relaxed(audit, clock):
    sm = SessionManager(AuthPolicy(require_user_verification=False), audit, clock)
    assert sm.login(AuthResult("alice", False))


def test_lockout_backs_off_exponentially(audit, clock):
    sm = SessionManager(AuthPolicy(max_failures=3, lockout_base=30, lockout_max=100), audit, clock)
    for _ in range(3):
        sm.record_failure("alice")
    assert sm.is_locked("alice")
    with pytest.raises(Locked):
        sm.login(OK)
    clock.advance(31)
    assert not sm.is_locked("alice")
    for _ in range(3):
        sm.record_failure("alice")
    clock.advance(31)
    assert sm.is_locked("alice")  # second lock is 60s
    clock.advance(30)
    for _ in range(3):
        sm.record_failure("alice")
    clock.advance(99)
    assert sm.is_locked("alice")  # capped at 100s, not 120
    clock.advance(2)
    assert sm.login(OK)


def test_success_clears_failures(audit, clock):
    sm = SessionManager(AuthPolicy(max_failures=3), audit, clock)
    sm.record_failure("alice")
    sm.record_failure("alice")
    sm.login(OK)
    sm.record_failure("alice")
    sm.record_failure("alice")
    assert not sm.is_locked("alice")


def test_second_login_replaces_first(sm):
    first = sm.login(OK)
    second = sm.login(OK)
    with pytest.raises(SessionExpired):
        sm.touch(first)
    assert sm.touch(second) == "alice"


def test_logout_and_revoke(sm):
    token = sm.login(OK)
    sm.logout(token)
    with pytest.raises(SessionExpired):
        sm.touch(token)
    sm.login(OK)
    assert sm.revoke_user("alice") == 1
    assert sm.active_sessions() == 0


def test_raw_token_never_stored_or_logged(sm, audit):
    token = sm.login(OK)
    assert all(token not in key for key in sm._sessions)
    assert token not in audit.path.read_text()
    assert "login" in actions(audit)


def test_events_are_audited(sm, audit, clock):
    token = sm.login(OK)
    clock.advance(100)
    with pytest.raises(StepUpRequired):
        sm.require_fresh(token, "read")
    clock.advance(30)
    with pytest.raises(SessionExpired):
        sm.touch(token)
    seen = actions(audit)
    assert {"login", "step_up_required", "session_ended"} <= set(seen)
    assert audit.verify().ok


@pytest.mark.parametrize(
    "kwargs",
    [
        {"idle_timeout": 0},
        {"idle_timeout": 100, "absolute_timeout": 50},
        {"max_failures": 0},
        {"lockout_base": 100, "lockout_max": 10},
    ],
)
def test_bad_policy_rejected(kwargs):
    with pytest.raises(ValueError):
        AuthPolicy(**kwargs)


# -- directory and enforcement point ---------------------------------------------------------
DIRECTORY = {
    "users": {
        "alice": {"roles": ["reader", "reviewer"], "classes": ["hr"]},
        "bob": {"roles": ["reviewer"]},
        "root": {"roles": ["admin"]},
    }
}


def test_directory_rejects_unknown_role_and_bad_id():
    with pytest.raises(ValueError):
        Directory.from_dict({"users": {"x": {"roles": ["god"]}}})
    with pytest.raises(ValueError):
        Directory.from_dict({"users": {"../etc": {"roles": ["reader"]}}})


def test_grants_only_for_readers():
    assert Directory.from_dict(DIRECTORY).grants() == {"alice": {"hr"}}


@pytest.fixture
def ops(env, audit, clock):
    pipeline = env.pipeline(passphrase=PASSPHRASE)
    sessions = SessionManager(AuthPolicy(), audit, clock)
    gate = env.gate({})
    return SecureOps(
        sessions, Directory.from_dict(DIRECTORY), gate, pipeline, env.store, audit
    ), pipeline


def test_reader_can_read_after_login(ops):
    secure, pipeline = ops
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    token = secure.sessions.login(OK)
    assert secure.read(token, item.id, "monthly run").startswith(b"employee_id")


def test_read_needs_fresh_verification(ops, clock):
    secure, pipeline = ops
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    token = secure.sessions.login(OK)
    clock.advance(90)
    secure.sessions.touch(token)
    with pytest.raises(StepUpRequired):
        secure.read(token, item.id, "monthly run")


def test_walk_away_locks_everything(ops, clock):
    secure, pipeline = ops
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    token = secure.sessions.login(OK)
    clock.advance(180)  # the toilet break
    with pytest.raises(SessionExpired):
        secure.read(token, item.id, "monthly run")


def test_role_denied_and_audited(ops, audit):
    secure, pipeline = ops
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    token = secure.sessions.login(AuthResult("bob", True))
    with pytest.raises(NotAuthorised):
        secure.read(token, item.id, "curious")
    with pytest.raises(NotAuthorised):
        secure.shred(token, "hr-v1")
    assert "action_denied" in actions(audit)


def test_reader_without_class_grant_denied_by_gate(ops):
    secure, pipeline = ops
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    secure.directory._users["alice"] = type(secure.directory._users["alice"])(
        "alice", frozenset({"reader"}), frozenset({"finance"})
    )
    secure.gate.grants = secure.directory.grants()
    token = secure.sessions.login(OK)
    with pytest.raises(AccessDenied):
        secure.read(token, item.id, "monthly run")


def test_release_uses_session_identity_for_four_eyes(ops):
    secure, pipeline = ops
    big = pipeline.ingest("p.csv", payroll_csv(), "alice", "hr_payroll")
    for _ in range(5):
        pipeline.ingest("n.csv", payroll_csv(10), "alice", "hr_payroll")
    held = pipeline.ingest("huge.csv", payroll_csv(400), "alice", "hr_payroll")
    assert big.state == "promoted" and held.state == "held"
    alice = secure.sessions.login(OK)
    with pytest.raises(PermissionError):
        secure.release(alice, held.id)  # alice submitted it, so she cannot release it
    bob = secure.sessions.login(AuthResult("bob", True))
    assert secure.release(bob, held.id).state == "promoted"


def test_admin_can_shred(ops, env):
    secure, _ = ops
    token = secure.sessions.login(AuthResult("root", True))
    secure.shred(token, "hr-v1")
    assert not env.store.exists("hr-v1")
