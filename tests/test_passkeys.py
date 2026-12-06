import json

import pytest
from softauth import SoftAuthenticator

from vault.auth import AuthError, AuthPolicy, Directory, Locked, SessionExpired, SessionManager
from vault.bootstrap import build_pipeline
from vault.passkeys import CredentialStore, PasskeyVerifier

RP, ORIGIN = "localhost", "http://localhost:8443"
DIRECTORY = {
    "users": {"alice": {"roles": ["reader"], "classes": ["hr"]}, "bob": {"roles": ["reader"]}}
}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def pk(env, tmp_path, clock):
    audit = build_pipeline(env.layout).audit
    directory = Directory.from_dict(DIRECTORY)
    sessions = SessionManager(AuthPolicy(max_failures=3), audit, clock)
    return PasskeyVerifier(
        rp_id=RP,
        rp_name="Vault",
        origin=ORIGIN,
        store=CredentialStore(tmp_path / "pk" / "c.json"),
        sessions=sessions,
        directory=directory,
        audit=audit,
        clock=clock,
    )


def enrol(pk, device, user="alice"):
    code = pk.issue_enrolment_code(user, "root")
    ticket, options = pk.begin_registration(user, code)
    pk.finish_registration(ticket, device.register(options), "laptop")


def login(pk, device, user="alice", **kw):
    ticket, options = pk.begin_login(user)
    return pk.finish_login(ticket, device.assert_(options, **kw))


def test_enrol_then_login(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    token = login(pk, dev)
    assert pk.sessions.touch(token) == "alice"


def test_enrolment_code_is_single_use(pk):
    code = pk.issue_enrolment_code("alice", "root")
    pk.begin_registration("alice", code)
    with pytest.raises(AuthError):
        pk.begin_registration("alice", code)


def test_enrolment_code_expires_and_is_user_bound(pk, clock):
    code = pk.issue_enrolment_code("alice", "root")
    with pytest.raises(AuthError):
        pk.begin_registration("bob", code)
    code = pk.issue_enrolment_code("alice", "root")
    clock.t += 601
    with pytest.raises(AuthError):
        pk.begin_registration("alice", code)


def test_cannot_issue_code_for_unknown_user(pk):
    with pytest.raises(ValueError):
        pk.issue_enrolment_code("nobody", "root")


def test_registration_needs_user_verification(pk):
    dev = SoftAuthenticator(RP, ORIGIN, verifies_user=False)
    code = pk.issue_enrolment_code("alice", "root")
    ticket, options = pk.begin_registration("alice", code)
    with pytest.raises(AuthError):
        pk.finish_registration(ticket, dev.register(options))


def test_login_without_user_verification_refused(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    dev.verifies_user = False  # finger not presented
    with pytest.raises(AuthError):
        login(pk, dev)


def test_phishing_origin_rejected(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    with pytest.raises(AuthError):
        login(pk, dev, origin="https://evil.example")


def test_challenge_is_single_use(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    ticket, options = pk.begin_login("alice")
    response = dev.assert_(options)
    pk.finish_login(ticket, response)
    with pytest.raises(AuthError):
        pk.finish_login(ticket, response)  # replay


def test_challenge_expires(pk, clock):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    ticket, options = pk.begin_login("alice")
    clock.t += 121
    with pytest.raises(AuthError):
        pk.finish_login(ticket, dev.assert_(options))


def test_other_persons_device_cannot_sign_in_as_alice(pk):
    alice, bob = SoftAuthenticator(RP, ORIGIN), SoftAuthenticator(RP, ORIGIN)
    enrol(pk, alice, "alice")
    enrol(pk, bob, "bob")
    ticket, options = pk.begin_login("alice")
    with pytest.raises(AuthError):
        pk.finish_login(ticket, bob.assert_(options))


def test_unknown_user_looks_the_same_then_fails(pk):
    ticket, options = pk.begin_login("ghost")
    assert json.loads(options)["challenge"]
    dev = SoftAuthenticator(RP, ORIGIN)
    with pytest.raises(AuthError):
        pk.finish_login(ticket, dev.assert_(options))


def test_clone_detected_by_counter(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    login(pk, dev)
    login(pk, dev)
    dev.counter = 0  # a cloned copy that does not know the real counter
    with pytest.raises(AuthError):
        login(pk, dev, bump=False)
    assert "passkey_clone_suspected" in (pk.audit.path.read_text())


def test_failures_lock_the_account(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    for _ in range(3):
        ticket, options = pk.begin_login("alice")
        with pytest.raises(AuthError):
            pk.finish_login(ticket, dev.assert_(options, origin="https://evil.example"))
    with pytest.raises(Locked):
        pk.begin_login("alice")


def test_step_up_with_fresh_touch(pk, clock):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    token = login(pk, dev)
    clock.t += 70
    pk.sessions.touch(token)
    ticket, options = pk.begin_step_up(token)
    pk.finish_step_up(token, ticket, dev.assert_(options))
    assert pk.sessions.require_fresh(token, "read") == "alice"


def test_step_up_with_another_persons_passkey_refused(pk):
    alice, bob = SoftAuthenticator(RP, ORIGIN), SoftAuthenticator(RP, ORIGIN)
    enrol(pk, alice, "alice")
    enrol(pk, bob, "bob")
    token = login(pk, alice, "alice")
    ticket, options = pk.begin_step_up(token)
    with pytest.raises(AuthError):
        pk.finish_step_up(token, ticket, bob.assert_(options))


def test_idle_session_still_expires_before_step_up(pk, clock):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    token = login(pk, dev)
    clock.t += 200
    with pytest.raises(SessionExpired):
        pk.begin_step_up(token)


def test_store_holds_only_public_material(pk):
    dev = SoftAuthenticator(RP, ORIGIN)
    enrol(pk, dev)
    text = pk.store.path.read_text()
    assert "alice" in text and "private" not in text.lower()
    assert oct(pk.store.path.stat().st_mode & 0o777) == "0o600"
    assert pk.store.remove_user("alice") == 1
