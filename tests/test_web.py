import json
import threading
import urllib.error
import urllib.request

import pytest
from conftest import PASSPHRASE, payroll_csv
from softauth import SoftAuthenticator

from vault.auth import AuthPolicy, Directory, SessionManager
from vault.passkeys import CredentialStore, PasskeyVerifier
from vault.secure_ops import SecureOps
from vault.web import CSP, WebApp, make_server

RP, ORIGIN = "localhost", "http://localhost:8443"
DIRECTORY = {"users": {"alice": {"roles": ["reader"], "classes": ["hr"]}}}


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def stack(env, tmp_path):
    clock = Clock()
    pipeline = env.pipeline(passphrase=PASSPHRASE)
    directory = Directory.from_dict(DIRECTORY)
    sessions = SessionManager(AuthPolicy(), pipeline.audit, clock)
    verifier = PasskeyVerifier(
        rp_id=RP, rp_name="Vault", origin=ORIGIN,
        store=CredentialStore(tmp_path / "pk" / "c.json"),
        sessions=sessions, directory=directory, audit=pipeline.audit, clock=clock,
    )  # fmt: skip
    ops = SecureOps(sessions, directory, env.gate({}), pipeline, env.store, pipeline.audit)
    item = pipeline.ingest("p.csv", payroll_csv(), "carol", "hr_payroll")
    return WebApp(verifier, ops, ORIGIN), verifier, clock, item


def post(app, path, body=None, token=None, origin=ORIGIN):
    headers = {"origin": origin} if origin else {}
    if token:
        headers["authorization"] = f"Bearer {token}"
    r = app.handle("POST", path, headers, json.dumps(body or {}).encode())
    return r.status, json.loads(r.body)


def sign_in(app, verifier, dev):
    code = verifier.issue_enrolment_code("alice", "admin-console")
    s, d = post(app, "/api/enrol/begin", {"user": "alice", "code": code})
    assert s == 200
    s, _ = post(
        app,
        "/api/enrol/finish",
        {"ticket": d["ticket"], "credential": dev.register(json.dumps(d["options"]))},
    )
    assert s == 200
    s, d = post(app, "/api/login/begin", {"user": "alice"})
    s, d = post(
        app,
        "/api/login/finish",
        {"ticket": d["ticket"], "credential": dev.assert_(json.dumps(d["options"]))},
    )
    assert s == 200
    return d["token"]


def test_full_flow_login_read_idle_logout(stack):
    app, verifier, clock, item = stack
    dev = SoftAuthenticator(RP, ORIGIN)
    token = sign_in(app, verifier, dev)
    s, d = post(app, "/api/read", {"item_id": item.id, "purpose": "monthly run"}, token)
    assert s == 200 and d["text"].startswith("employee_id")
    s, d = post(app, "/api/status", token=token)
    assert s == 200 and d["idle_left"] > 100
    clock.t += 130  # walk away
    s, _ = post(app, "/api/read", {"item_id": item.id, "purpose": "x"}, token)
    assert s == 401
    assert post(app, "/api/status", token=token)[0] == 401


def test_status_does_not_extend_the_session(stack):
    app, verifier, clock, _ = stack
    token = sign_in(app, verifier, SoftAuthenticator(RP, ORIGIN))
    for _ in range(5):
        clock.t += 30
        post(app, "/api/status", token=token)
    assert post(app, "/api/status", token=token)[0] == 401


def test_step_up_over_http(stack):
    app, verifier, clock, item = stack
    dev = SoftAuthenticator(RP, ORIGIN)
    token = sign_in(app, verifier, dev)
    clock.t += 70
    post(app, "/api/ping", token=token)
    s, d = post(app, "/api/read", {"item_id": item.id, "purpose": "run"}, token)
    assert (s, d["error"]) == (403, "step_up_required")
    s, d = post(app, "/api/stepup/begin", token=token)
    s, _ = post(
        app,
        "/api/stepup/finish",
        {"ticket": d["ticket"], "credential": dev.assert_(json.dumps(d["options"]))},
        token,
    )
    assert s == 200
    assert post(app, "/api/read", {"item_id": item.id, "purpose": "run"}, token)[0] == 200


def test_wrong_or_missing_origin_rejected(stack):
    app, *_ = stack
    assert post(app, "/api/login/begin", {"user": "alice"}, origin="https://evil.example")[0] == 403
    assert post(app, "/api/login/begin", {"user": "alice"}, origin=None)[0] == 403


def test_no_token_cannot_read(stack):
    app, _, _, item = stack
    assert post(app, "/api/read", {"item_id": item.id, "purpose": "x"})[0] == 401


def test_bad_json_and_unknown_routes(stack):
    app, *_ = stack
    assert app.handle("POST", "/api/ping", {"origin": ORIGIN}, b"[1,2]").status == 400
    assert app.handle("POST", "/api/nope", {"origin": ORIGIN}, b"{}").status == 404
    assert app.handle("PUT", "/api/ping", {}, b"").status == 405
    assert app.handle("GET", "/secret", {}, b"").status == 404


def test_real_server_headers_and_page(stack):
    app, *_ = stack
    server = make_server(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as r:  # noqa: S310
            html = r.read().decode()
            assert r.headers["Content-Security-Policy"] == CSP
            assert r.headers["Cache-Control"] == "no-store"
        assert "Sign in with fingerprint" in html and "<script>" not in html
        req = urllib.request.Request(  # noqa: S310
            f"http://127.0.0.1:{port}/api/ping", data=b"{}", method="POST"
        )
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req)  # noqa: S310
        assert err.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
