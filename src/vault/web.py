"""A small local web front end for passkey sign-in, built on the standard library only.

It binds to 127.0.0.1 by default. Do not expose it to a network without TLS in front of it:
WebAuthn requires HTTPS everywhere except localhost, and session tokens must not travel in clear.

Safety rules in this file:
* every POST must carry an Origin header equal to the configured origin (blocks cross-site
  requests);
* the session token travels in an Authorization header and lives only in the page's memory,
  never in a cookie or in browser storage;
* responses are never cached, and a strict Content-Security-Policy forbids inline script;
* request bodies are capped at 64 KB and errors are short and generic;
* the page shows data with textContent only and wipes it on sign-out or timeout.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any

from vault.auth import AuthError, Locked, NotAuthorised, SessionExpired, StepUpRequired
from vault.gate import AccessDenied, RateLimited
from vault.passkeys import PasskeyVerifier
from vault.secure_ops import SecureOps

MAX_BODY = 64 * 1024
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}


@dataclass
class Response:
    status: int
    body: bytes
    content_type: str = "application/json"


def _json(status: int, data: dict[str, Any]) -> Response:
    return Response(status, json.dumps(data).encode())


class WebApp:
    """Request handling without any sockets, so it can be tested directly."""

    def __init__(self, verifier: PasskeyVerifier, ops: SecureOps, origin: str) -> None:
        self.verifier, self.ops, self.origin = verifier, ops, origin
        self._assets = {
            path: (resources.files("vault.webui").joinpath(name).read_bytes(), ctype)
            for path, (name, ctype) in _ASSETS.items()
        }

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes) -> Response:
        if method == "GET":
            asset = self._assets.get(path)
            if asset is None:
                return _json(404, {"error": "not found"})
            return Response(200, asset[0], asset[1])
        if method != "POST" or not path.startswith("/api/"):
            return _json(405, {"error": "not allowed"})
        if headers.get("origin") != self.origin:
            return _json(403, {"error": "bad origin"})
        try:
            data = json.loads(body or b"{}")
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return _json(400, {"error": "bad request"})
        token = headers.get("authorization", "").removeprefix("Bearer ").strip()
        try:
            return self._route(path, data, token)
        except Locked:
            return _json(423, {"error": "locked"})
        except StepUpRequired:
            return _json(403, {"error": "step_up_required"})
        except SessionExpired:
            return _json(401, {"error": "expired"})
        except (NotAuthorised, AccessDenied, PermissionError):
            return _json(403, {"error": "not available"})
        except RateLimited:
            return _json(429, {"error": "slow down"})
        except AuthError:
            return _json(401, {"error": "failed"})
        except (KeyError, TypeError, ValueError):
            return _json(400, {"error": "bad request"})

    def _route(self, path: str, d: dict[str, Any], token: str) -> Response:
        v, s = self.verifier, self.verifier.sessions
        if path == "/api/enrol/begin":
            ticket, options = v.begin_registration(str(d["user"]), str(d["code"]))
            return _json(200, {"ticket": ticket, "options": json.loads(options)})
        if path == "/api/enrol/finish":
            v.finish_registration(str(d["ticket"]), d["credential"], str(d.get("label", "device")))
            return _json(200, {"ok": True})
        if path == "/api/login/begin":
            ticket, options = v.begin_login(str(d["user"]))
            return _json(200, {"ticket": ticket, "options": json.loads(options)})
        if path == "/api/login/finish":
            return _json(200, {"token": v.finish_login(str(d["ticket"]), d["credential"])})
        if path == "/api/stepup/begin":
            ticket, options = v.begin_step_up(token)
            return _json(200, {"ticket": ticket, "options": json.loads(options)})
        if path == "/api/stepup/finish":
            v.finish_step_up(token, str(d["ticket"]), d["credential"])
            return _json(200, {"ok": True})
        if path == "/api/status":
            info = s.peek(token)
            return _json(200, info) if info else _json(401, {"error": "expired"})
        if path == "/api/ping":
            s.touch(token)
            return _json(200, {"ok": True})
        if path == "/api/read":
            data = self.ops.read(token, str(d["item_id"]), str(d["purpose"]))
            return _json(200, {"text": data.decode("utf-8", errors="replace")})
        if path == "/api/logout":
            s.logout(token)
            return _json(200, {"ok": True})
        return _json(404, {"error": "not found"})


def make_server(app: WebApp, host: str = "127.0.0.1", port: int = 8443) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, resp: Response) -> None:
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(resp.body)

        def _run(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(_json(413, {"error": "too large"}))
                return
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            self._send(app.handle(method, self.path.split("?")[0], headers, body))

        def do_GET(self) -> None:  # noqa: N802
            self._run("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._run("POST")

        def log_message(self, *args: Any) -> None:  # keep tokens and ids out of console logs
            return

    return ThreadingHTTPServer((host, port), Handler)
