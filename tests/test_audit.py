import json

import pytest

from vault.audit import AuditLog

KEY = b"k" * 32


@pytest.fixture
def log(tmp_path):
    audit = AuditLog(tmp_path / "audit.log", KEY)
    for i in range(5):
        audit.append("alice", "received", f"item{i}", {"n": i})
    return audit


def lines(audit):
    return audit.path.read_text().splitlines()


def write(audit, new_lines):
    audit.path.write_text("\n".join(new_lines) + "\n")


def test_intact_log_verifies(log):
    result = log.verify()
    assert result.ok and result.entries == 5


def test_empty_log_verifies(tmp_path):
    assert AuditLog(tmp_path / "a.log", KEY).verify().ok


def test_editing_an_entry_is_detected(log):
    rows = lines(log)
    rows[1] = rows[1].replace("alice", "mallory")
    write(log, rows)
    result = log.verify()
    assert not result.ok and result.broken_at == 2


def test_deleting_a_middle_entry_is_detected(log):
    rows = lines(log)
    del rows[2]
    write(log, rows)
    assert not log.verify().ok


def test_reordering_entries_is_detected(log):
    rows = lines(log)
    rows[1], rows[2] = rows[2], rows[1]
    write(log, rows)
    assert not log.verify().ok


def test_truncation_needs_an_external_anchor(log):
    head, count = log.verify().head, log.verify().entries
    write(log, lines(log)[:-1])
    assert log.verify().ok  # a shorter chain is still internally consistent
    assert not log.verify(expected_count=count).ok
    assert not log.verify(expected_head=head).ok


def test_without_the_key_a_chain_cannot_be_forged(log, tmp_path):
    rows = [json.loads(r) for r in lines(log)]
    rows[0]["actor"] = "mallory"
    forger = AuditLog(tmp_path / "forged.log", b"wrong-key-wrong-key-wrong-key!!")
    forger.path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    assert not forger.verify().ok


def test_garbage_file_does_not_crash(log):
    log.path.write_text("this is not json\n")
    assert not log.verify().ok


def test_short_key_is_refused(tmp_path):
    with pytest.raises(ValueError):
        AuditLog(tmp_path / "a.log", b"short")


def test_entries_are_numbered_and_chained(log):
    entries = log.entries()
    assert [e["seq"] for e in entries] == [1, 2, 3, 4, 5]
    assert entries[1]["prev"] == entries[0]["mac"]
