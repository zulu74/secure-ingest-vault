import os
import stat

import pytest
from conftest import GOOD_ROW, HEADER, payroll_csv

from vault import pipeline as pl
from vault.inspection import EICAR

GOOD = (HEADER + GOOD_ROW).encode()


def actions(env):
    return [e["action"] for e in env.pipeline().audit.entries()]


def test_clean_file_is_backed_up_then_promoted(env):
    item = env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")
    root = env.layout.data_dir
    assert item.state == pl.PROMOTED
    assert (root / "backup" / f"{item.id}.siv").exists()
    assert (root / "promoted" / f"{item.id}.siv").exists()
    assert actions(env) == ["received", "backed_up", "promoted"]  # backup strictly first


def test_no_plaintext_survives_anywhere_on_disk(env):
    env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")
    for path in env.layout.data_dir.rglob("*"):
        if path.is_file():
            blob = path.read_bytes()
            assert b"Mokoena" not in blob and b"6810281033098" not in blob, path
    assert list((env.layout.data_dir / "quarantine").iterdir()) == []


def test_promoted_and_backup_files_are_read_only(env):
    item = env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")
    for folder in ("backup", "promoted"):
        mode = stat.S_IMODE(os.stat(env.layout.data_dir / folder / f"{item.id}.siv").st_mode)
        assert mode == 0o400


def test_backup_and_live_copy_use_different_keys(env):
    item = env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")
    assert item.key_id == "hr-v1" and item.backup_key_id == "hr-backup-v1"


def test_malware_is_rejected_and_kept_only_as_a_sealed_sample(env):
    item = env.pipeline().ingest("pay.csv", GOOD + EICAR, "mallory", "hr_payroll")
    root = env.layout.data_dir
    assert item.state == pl.REJECTED
    assert not (root / "promoted" / f"{item.id}.siv").exists()
    assert not (root / "backup" / f"{item.id}.siv").exists()
    assert EICAR not in (root / "forensics" / f"{item.id}.siv").read_bytes()
    assert list((root / "quarantine").iterdir()) == []


def test_unknown_policy_and_bad_ids_are_refused(env):
    pipeline = env.pipeline()
    with pytest.raises(KeyError):
        pipeline.submit("a.csv", GOOD, "alice", "nope")
    for bad in ["../x", "short", "G" * 32]:
        with pytest.raises(ValueError):
            pipeline.get(bad)
    with pytest.raises(KeyError):
        pipeline.get("0" * 32)


def test_file_names_are_sanitised(env):
    item = env.pipeline().submit("../../etc/pass wd?.csv", GOOD, "alice", "hr_payroll")
    assert "/" not in item.original_name and " " not in item.original_name


def _held(env, pipeline=None):
    pipeline = pipeline or env.pipeline()
    for _ in range(5):
        pipeline.ingest("n.csv", payroll_csv(10), "alice", "hr_payroll")
    return pipeline.ingest("huge.csv", payroll_csv(400), "alice", "hr_payroll")


def test_odd_file_is_held_not_promoted(env):
    item = _held(env)
    assert item.state == pl.HELD
    assert (env.layout.data_dir / "held" / f"{item.id}.siv").exists()
    assert not (env.layout.data_dir / "promoted" / f"{item.id}.siv").exists()


def test_four_eyes_release(env):
    reviewer = env.pipeline(passphrase="test-passphrase-123456")
    item = _held(env, reviewer)
    with pytest.raises(PermissionError):
        reviewer.release(item.id, "alice")  # the submitter
    assert reviewer.get(item.id).state == pl.HELD
    assert reviewer.release(item.id, "bob").state == pl.PROMOTED
    assert "release_denied" in actions(env) and "released" in actions(env)


def test_reviewer_allow_list(env):
    reviewer = env.pipeline(passphrase="test-passphrase-123456", reviewers={"carol"})
    item = _held(env, reviewer)
    with pytest.raises(PermissionError):
        reviewer.release(item.id, "bob")
    assert reviewer.release(item.id, "carol").state == pl.PROMOTED


def test_ingest_worker_cannot_release_because_it_has_no_key(env):
    worker = env.pipeline()
    item = _held(env, worker)
    with pytest.raises(RuntimeError):
        worker.release(item.id, "bob")


def test_release_rechecks_blocking_rules(env):
    reviewer = env.pipeline(passphrase="test-passphrase-123456")
    item = _held(env, reviewer)
    # Swap the stored policy for a stricter one after the file was held.
    strict = env.layout.policy_dir / "hr_payroll.json"
    strict.write_text(strict.read_text().replace('"max_bytes": 5000000', '"max_bytes": 100'))
    assert reviewer.release(item.id, "bob").state == pl.REJECTED


def test_reviewer_can_reject_a_held_file(env):
    pipeline = env.pipeline()
    item = _held(env, pipeline)
    assert pipeline.reject_held(item.id, "bob").state == pl.REJECTED
    with pytest.raises(ValueError):
        pipeline.reject_held(item.id, "bob")
    with pytest.raises(ValueError):
        pipeline.release(item.id, "bob")


def test_cannot_process_twice(env):
    pipeline = env.pipeline()
    item = pipeline.ingest("pay.csv", GOOD, "alice", "hr_payroll")
    with pytest.raises(ValueError):
        pipeline.process(item.id)


def test_if_the_backup_fails_nothing_is_promoted_and_plaintext_is_wiped(env):
    pipeline = env.pipeline()
    item = pipeline.submit("pay.csv", GOOD, "alice", "hr_payroll")
    (env.layout.data_dir / "backup" / f"{item.id}.siv").write_bytes(b"in the way")
    with pytest.raises(FileExistsError):
        pipeline.process(item.id)
    assert not (env.layout.data_dir / "promoted" / f"{item.id}.siv").exists()
    assert list((env.layout.data_dir / "quarantine").iterdir()) == []


def test_list_items_and_summaries(env):
    pipeline = env.pipeline()
    pipeline.ingest("pay.csv", GOOD, "alice", "hr_payroll")
    assert len(pipeline.list_items()) == 1
    assert pl.summarise([]) == {"count": 0, "codes": []}


def test_audit_never_records_file_contents(env):
    env.pipeline().ingest("pay.csv", GOOD, "alice", "hr_payroll")
    log = env.layout.audit_path.read_text()
    assert "Mokoena" not in log and "6810281033098" not in log
