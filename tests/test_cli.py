import json

import pytest
from conftest import GOOD_ROW, HEADER, PASSPHRASE, REPO, payroll_csv

from vault import cli
from vault.demo import main as demo_main


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VAULT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VAULT_KEY_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("VAULT_POLICY_DIR", str(REPO / "policies"))
    monkeypatch.setenv("VAULT_GRANTS", str(tmp_path / "grants.json"))
    monkeypatch.setenv("VAULT_PASSPHRASE", PASSPHRASE)
    (tmp_path / "grants.json").write_text(json.dumps({"bob": ["hr"]}))

    def call(*args):
        code = cli.main(list(args))
        return code, capsys.readouterr()

    return call


def test_full_workflow(run, tmp_path):
    code, out = run("init")
    assert code == 0 and "hr-v1" in out.out
    assert run("init")[1].out.startswith("keys created: none")

    good = tmp_path / "pay.csv"
    good.write_bytes((HEADER + GOOD_ROW).encode())
    code, out = run("ingest", str(good), "--policy", "hr_payroll", "--submitter", "alice")
    item_id = out.out.split()[0]
    assert code == 0 and "promoted" in out.out

    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"employee_id,full_name,sa_id,gross_pay,pay_date,extra\n")
    code, out = run("ingest", str(bad), "--policy", "hr_payroll", "--submitter", "mallory")
    assert code == 2 and "schema_unexpected_column" in out.out

    assert "promoted" in run("list")[1].out
    assert run("verify-audit")[0] == 0

    code, out = run("read", item_id, "--principal", "bob", "--purpose", "payroll")
    assert code == 0
    code, out = run("read", item_id, "--principal", "eve", "--purpose", "snooping")
    assert code == 3 and "denied" in out.err


def test_shred_requires_confirmation(run):
    run("init")
    with pytest.raises(SystemExit):
        run("shred", "hr-v1")
    code, out = run("shred", "hr-v1", "--yes")
    assert code == 0 and "unrecoverable" in out.out


def test_hold_and_release_from_the_command_line(run, tmp_path):
    run("init")
    for i in range(5):
        f = tmp_path / f"n{i}.csv"
        f.write_bytes(payroll_csv(10))
        run("ingest", str(f), "--policy", "hr_payroll", "--submitter", "alice")
    big = tmp_path / "big.csv"
    big.write_bytes(payroll_csv(400))
    code, out = run("ingest", str(big), "--policy", "hr_payroll", "--submitter", "alice")
    held_id = out.out.split()[0]
    assert code == 2 and "held" in out.out
    assert run("release", held_id, "--reviewer", "alice")[0] == 3
    assert run("release", held_id, "--reviewer", "bob")[0] == 0


def test_plant_canary_and_audit_tamper_detection(run, tmp_path):
    run("init")
    code, out = run("plant-canary", "--policy", "hr_payroll")
    assert code == 0 and "decoy planted" in out.out
    log = tmp_path / "data" / "audit.log"
    log.write_text(log.read_text().replace("canary-planter", "someone-else", 1))
    code, out = run("verify-audit")
    assert code == 1 and "TAMPERED" in out.out


def test_a_weak_or_missing_passphrase_is_refused(run, monkeypatch):
    monkeypatch.setenv("VAULT_PASSPHRASE", "short")
    with pytest.raises(SystemExit):
        run("init")


def test_demo_passes_all_its_own_checks(capsys):
    assert demo_main() == 0
    assert "ALL CHECKS PASSED" in capsys.readouterr().out


def test_audit_log_can_live_on_its_own_volume(run, tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_AUDIT_DIR", str(tmp_path / "audit"))
    run("init")
    f = tmp_path / "pay.csv"
    f.write_bytes((HEADER + GOOD_ROW).encode())
    run("ingest", str(f), "--policy", "hr_payroll", "--submitter", "alice")
    assert (tmp_path / "audit" / "audit.log").exists()
    assert not (tmp_path / "data" / "audit.log").exists()
    assert run("verify-audit")[0] == 0
