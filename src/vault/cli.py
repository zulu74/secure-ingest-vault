"""Command-line interface.

Configuration comes from environment variables so secrets never appear in shell history:

    VAULT_DATA_DIR     where quarantine, backups and promoted records live  (default ./data)
    VAULT_KEY_DIR      where keys and secrets live                           (default ./keys)
    VAULT_POLICY_DIR   policy files                                          (default ./policies)
    VAULT_AUDIT_DIR    optional separate folder for audit.log                 (default: data dir)
    VAULT_GRANTS       JSON file mapping person -> classifications           (default ./grants.json)
    VAULT_PASSPHRASE   unlocks private keys (only for init, release, read, shred)
    VAULT_CRYPTO_PROFILE  cnsa2 (default) or standard, for NEW keys only
    VAULT_CLAMD_HOST   optional ClamAV daemon host (port 3310) for antivirus scanning
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from pathlib import Path

from vault import __version__
from vault.bootstrap import (
    Layout,
    build_gate,
    build_pipeline,
    ensure_secret,
    init_keys,
    load_grants,
    required_key_ids,
)
from vault.canary import plant
from vault.crypto import DEFAULT_PROFILE, PROFILE_ALIASES, resolve_profile
from vault.gate import AccessDenied, RateLimited
from vault.inspection import ClamdScanner
from vault.keys import PrivateKeyStore


def _layout() -> Layout:
    return Layout(
        Path(os.environ.get("VAULT_DATA_DIR", "data")),
        Path(os.environ.get("VAULT_KEY_DIR", "keys")),
        Path(os.environ.get("VAULT_POLICY_DIR", "policies")),
        Path(os.environ["VAULT_AUDIT_DIR"]) if os.environ.get("VAULT_AUDIT_DIR") else None,
    )


def _passphrase() -> str:
    value = os.environ.get("VAULT_PASSPHRASE", "")
    if len(value) < 12:
        sys.exit("error: set VAULT_PASSPHRASE (at least 12 characters) in the environment")
    return value


def _scanner():
    host = os.environ.get("VAULT_CLAMD_HOST")
    return ClamdScanner(host).scan if host else None


def _cmd_init(args: argparse.Namespace) -> int:
    layout = _layout()
    profile = args.profile or os.environ.get("VAULT_CRYPTO_PROFILE") or DEFAULT_PROFILE
    try:
        resolve_profile(profile)
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    store = PrivateKeyStore(layout.priv, layout.pub, _passphrase(), profile=profile)
    created = init_keys(store, required_key_ids(layout.policy_dir))
    ensure_secret(layout.key_dir / "audit.key")
    ensure_secret(layout.key_dir / "canary.key")
    print(f"keys created: {', '.join(created) or 'none (already present)'}")
    print(f"crypto profile for new keys: {profile}")
    print("Back up the key directory and remember the passphrase: without both, data is lost.")
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    pipeline = build_pipeline(_layout(), scanner=_scanner())
    data = Path(args.file).read_bytes()
    item = pipeline.ingest(Path(args.file).name, data, args.submitter, args.policy)
    print(f"{item.id}  {item.state}")
    for finding in item.findings:
        print(f"  [{finding['severity']}] {finding['code']}: {finding['message']}")
    return 0 if item.state == "promoted" else 2


def _cmd_list(_: argparse.Namespace) -> int:
    for item in build_pipeline(_layout()).list_items():
        print(f"{item.id}  {item.state:<10} {item.policy:<16} {item.original_name}")
    return 0


def _cmd_release(args: argparse.Namespace) -> int:
    pipeline = build_pipeline(_layout(), passphrase=_passphrase(), scanner=_scanner())
    try:
        item = pipeline.release(args.id, args.reviewer)
    except PermissionError as exc:
        print(f"denied: {exc}")
        return 3
    print(f"{item.id}  {item.state}")
    return 0


def _cmd_read(args: argparse.Namespace) -> int:
    layout = _layout()
    gate = build_gate(
        layout,
        _passphrase(),
        load_grants(Path(os.environ.get("VAULT_GRANTS", "grants.json"))),
        alert=lambda message: print(f"ALERT: {message}", file=sys.stderr),
    )
    try:
        data = gate.read(args.principal, args.id, args.purpose)
    except (AccessDenied, RateLimited) as exc:
        print(f"denied: {exc}", file=sys.stderr)
        return 3
    sys.stdout.buffer.write(data)
    return 0


def _cmd_verify(_: argparse.Namespace) -> int:
    layout = _layout()
    audit = build_pipeline(layout).audit
    result = audit.verify()
    if result.ok:
        print(f"audit log OK: {result.entries} entries, head {result.head}")
        return 0
    print(f"AUDIT LOG TAMPERED at entry {result.broken_at}: {result.reason}")
    return 1


def _cmd_shred(args: argparse.Namespace) -> int:
    if not args.yes:
        sys.exit("refusing: this destroys data permanently. Re-run with --yes to confirm.")
    layout = _layout()
    PrivateKeyStore(layout.priv, layout.pub, _passphrase()).destroy(args.key_id)
    print(f"key {args.key_id} destroyed; data encrypted under it is now unrecoverable")
    return 0


def _cmd_canary(args: argparse.Namespace) -> int:
    layout = _layout()
    pipeline = build_pipeline(layout)
    from vault.gate import CanaryRegistry

    registry = CanaryRegistry(
        layout.key_dir / "canaries.json", ensure_secret(layout.key_dir / "canary.key")
    )
    item = plant(pipeline, registry, args.policy, args.name)
    print(f"decoy planted: {item.id}")
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    import json as _json

    from vault.auth import AuthPolicy, Directory, SessionManager
    from vault.passkeys import CredentialStore, PasskeyVerifier
    from vault.secure_ops import SecureOps
    from vault.web import WebApp, make_server

    layout = _layout()
    passphrase = _passphrase()
    path = Path(os.environ.get("VAULT_DIRECTORY", "directory.json"))
    if not path.exists():
        sys.exit(f"error: directory file {path} not found (see docs/ADR 0006 for the format)")
    directory = Directory.from_dict(_json.loads(path.read_text(encoding="utf-8")))
    pipeline = build_pipeline(layout, passphrase=passphrase, scanner=_scanner())
    gate = build_gate(layout, passphrase, {}, alert=lambda m: print(f"ALERT: {m}", file=sys.stderr))
    sessions = SessionManager(AuthPolicy(), pipeline.audit)
    origin = f"http://localhost:{args.port}"
    verifier = PasskeyVerifier(
        rp_id="localhost",
        rp_name="Secure Ingest Vault",
        origin=origin,
        store=CredentialStore(layout.key_dir / "passkeys" / "credentials.json"),
        sessions=sessions,
        directory=directory,
        audit=pipeline.audit,
    )
    ops = SecureOps(sessions, directory, gate, pipeline, gate.store, pipeline.audit)
    for user in args.enrol or []:
        print(
            f"one-time enrolment code for {user} (10 minutes): "
            f"{verifier.issue_enrolment_code(user, 'admin-console')}"
        )
    server = make_server(WebApp(verifier, ops, origin), "127.0.0.1", args.port)
    print(f"open {origin} in Chrome or Edge on this computer. Ctrl+C to stop.")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


def _cmd_demo(_: argparse.Namespace) -> int:
    from vault.demo import main as demo_main

    return demo_main()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vault", description=__doc__.split("\n")[0])
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="create keys and secrets")
    p.add_argument("--profile", choices=sorted(PROFILE_ALIASES), help="crypto profile for new keys")
    p.set_defaults(fn=_cmd_init)
    p = sub.add_parser("ingest", help="quarantine, inspect and (if clean) promote a file")
    p.add_argument("file")
    p.add_argument("--policy", required=True)
    p.add_argument("--submitter", required=True)
    p.set_defaults(fn=_cmd_ingest)
    sub.add_parser("list", help="list items and their state").set_defaults(fn=_cmd_list)
    p = sub.add_parser("release", help="release a held file (needs a second person)")
    p.add_argument("id")
    p.add_argument("--reviewer", required=True)
    p.set_defaults(fn=_cmd_release)
    p = sub.add_parser("read", help="read one record through the decrypt gate")
    p.add_argument("id")
    p.add_argument("--principal", required=True)
    p.add_argument("--purpose", required=True)
    p.set_defaults(fn=_cmd_read)
    sub.add_parser("verify-audit", help="check the audit log has not been altered").set_defaults(
        fn=_cmd_verify
    )
    p = sub.add_parser("shred", help="destroy a key (permanent)")
    p.add_argument("key_id")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=_cmd_shred)
    p = sub.add_parser("plant-canary", help="plant a decoy record")
    p.add_argument("--policy", required=True)
    p.add_argument("--name", default="payroll_archive_2025.csv")
    p.set_defaults(fn=_cmd_canary)
    p = sub.add_parser("web", help="local passkey sign-in page (needs the passkeys extra)")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--enrol", action="append", metavar="USER", help="print an enrolment code")
    p.set_defaults(fn=_cmd_web)
    sub.add_parser("demo", help="run the breach demonstration in a temp folder").set_defaults(
        fn=_cmd_demo
    )
    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
