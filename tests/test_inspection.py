import io
import socket
import struct
import threading
import zipfile
from pathlib import Path
from random import Random

import pytest
from conftest import GOOD_ROW, HEADER, REPO, payroll_csv

from vault import inspection as ins
from vault.inspection import Candidate, ClamdScanner, PolicyStore, ScannerUnavailable, Severity

POLICIES = PolicyStore(REPO / "policies")
HR = POLICIES.get("hr_payroll")
FIN = POLICIES.get("finance_ledger")


def run(name, data, policy=HR, scanner=None, recent=None):
    return ins.inspect(Candidate(name, data, policy, recent or []), scanner)


def codes(findings, severity=None):
    return {f.code for f in findings if severity is None or f.severity is severity}


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_a_clean_file_has_no_findings():
    assert run("pay.csv", (HEADER + GOOD_ROW).encode()) == []


def test_utf8_with_bom_is_accepted():
    assert run("pay.csv", b"\xef\xbb\xbf" + (HEADER + GOOD_ROW).encode()) == []


# -- type and size -------------------------------------------------------------------------


def test_empty_file_blocked():
    assert "empty_file" in codes(run("a.csv", b""))


def test_oversize_file_blocked():
    big = Candidate("a.csv", b"x" * 10, ins.Policy.from_dict({**_raw(HR), "max_bytes": 5}))
    assert "too_large" in codes(ins.inspect(big))


def _raw(policy):
    return {
        "name": policy.name,
        "classification": policy.classification,
        "key_id": policy.key_id,
        "allowed_extensions": list(policy.allowed_extensions),
        "max_bytes": policy.max_bytes,
        "columns": [{"name": c.name, "type": c.type} for c in policy.columns],
    }


def test_extension_not_allowed():
    assert "extension_not_allowed" in codes(run("a.exe", b"hello"))


def _pe() -> bytes:
    blob = bytearray(b"MZ" + b"\x00" * 0x7E)
    struct.pack_into("<I", blob, 0x3C, 0x40)
    blob[0x40:0x44] = b"PE\x00\x00"
    return bytes(blob)


@pytest.mark.parametrize(
    "data",
    [
        _pe(),
        b"\x7fELF\x02\x01\x01\x00",
        b"#!/bin/sh\nrm -rf /\n",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 20,
    ],
)
def test_disguised_executables_are_blocked(data):
    assert "dangerous_content_type" in codes(run("payroll.csv", data))


def test_extension_must_match_content():
    assert "type_mismatch" in codes(run("payroll.csv", b"%PDF-1.7\n" + b"x" * 50))
    assert "type_mismatch" in codes(run("payroll.csv", b"\x00\x01\x02binary\x00"))


def test_text_starting_with_mz_is_not_mistaken_for_a_program():
    assert ins.detect_kind(b"MZ,1,2\n" + b"a" * 100) == "text"


# -- malware -------------------------------------------------------------------------------


def test_antivirus_test_string_is_blocked():
    data = (HEADER + GOOD_ROW).encode() + ins.EICAR
    assert "malware_test_signature" in codes(run("pay.csv", data))


def _fake_clamd(reply: bytes) -> int:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            data = b""
            while not data.endswith(b"\x00\x00\x00\x00"):
                part = conn.recv(65536)
                if not part:
                    break
                data += part
            conn.sendall(reply)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def test_clamd_clean_and_infected():
    assert ClamdScanner("127.0.0.1", _fake_clamd(b"stream: OK\x00")).scan(b"data") is None
    assert (
        ClamdScanner("127.0.0.1", _fake_clamd(b"stream: Win.Test.Foo FOUND\x00")).scan(b"data")
        == "Win.Test.Foo"
    )


def test_malware_hit_from_scanner_blocks():
    findings = run("pay.csv", (HEADER + GOOD_ROW).encode(), scanner=lambda d: "Win.Evil")
    assert "malware_detected" in codes(findings, Severity.BLOCK)


def test_scanner_down_fails_closed():
    def down(_):
        raise ScannerUnavailable("down")

    assert "scanner_unavailable" in codes(
        run("pay.csv", (HEADER + GOOD_ROW).encode(), scanner=down)
    )
    with pytest.raises(ScannerUnavailable):
        ClamdScanner("127.0.0.1", 1, timeout=0.2).scan(b"x")
    with pytest.raises(ScannerUnavailable):
        ClamdScanner("127.0.0.1", _fake_clamd(b"stream: size limit exceeded ERROR\x00")).scan(b"x")


# -- CSV -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cell", ["=1+1", "@SUM(A1)", "+cmd|' /C calc'!A0", "-2+3+cmd|' /C calc'!A0", "\t=1"]
)
def test_formula_injection_blocked(cell):
    row = f'1,"{cell}",6810281033098,1.00,2026-11-25\n'
    assert "formula_injection" in codes(run("pay.csv", (HEADER + row).encode()))


def test_negative_numbers_and_phone_numbers_are_not_injection():
    assert "formula_injection" not in codes(
        run("p.csv", (HEADER + "1,+27 82 123 4567,6810281033098,-250.50,2026-11-25\n").encode())
    )


def test_unexpected_and_missing_columns_blocked():
    assert "schema_unexpected_column" in codes(
        run("p.csv", b"employee_id,full_name,sa_id,gross_pay,pay_date,bank_account\n")
    )
    assert "schema_missing_column" in codes(run("p.csv", b"employee_id,full_name\n1,x\n"))


@pytest.mark.parametrize(
    "row",
    [
        "x,Name,6810281033098,1.00,2026-11-25",
        "1,Name,1234567890123,1.00,2026-11-25",
        "1,Name,6810281033098,abc,2026-11-25",
        "1,Name,6810281033098,1.00,2026-13-45",
        "1,Name,6810281033098,1.00,25/11/2026",
    ],
)
def test_invalid_values_blocked(row):
    assert "schema_invalid_value" in codes(run("p.csv", (HEADER + row + "\n").encode()))


def test_ragged_rows_and_malformed_csv_blocked():
    assert "csv_ragged_rows" in codes(run("p.csv", (HEADER + "1,Name\n").encode()))
    assert "csv_malformed" in codes(run("p.csv", (HEADER + '1,"unclosed\n').encode()))


def test_too_many_rows_blocked():
    small = ins.Policy.from_dict({**_raw(HR), "max_rows": 2})
    assert "too_many_rows" in codes(ins.inspect(Candidate("p.csv", payroll_csv(5), small)))


def test_regex_column_type():
    ok = b"entry_id,account_code,description,amount,booked_on\n1,AB-1234,Rent,100.00,2026-01-02\n"
    bad = ok.replace(b"AB-1234", b"zz")
    assert run("l.csv", ok, FIN) == []
    assert "schema_invalid_value" in codes(run("l.csv", bad, FIN))


# -- personal data -------------------------------------------------------------------------


def test_payment_card_number_blocked():
    row = "1,4111 1111 1111 1111,6810281033098,1.00,2026-11-25\n"
    assert "card_number_present" in codes(run("p.csv", (HEADER + row).encode()), Severity.BLOCK)


def test_id_number_in_the_wrong_column_is_held_for_review():
    row = "1,Name 6810281033098,6810281033098,1.00,2026-11-25\n"
    assert "unexpected_id_numbers" in codes(run("p.csv", (HEADER + row).encode()), Severity.WARN)


def test_findings_never_contain_the_matched_values():
    row = "1,4111111111111111,6810281033098,1.00,2026-11-25\n"
    for finding in run("p.csv", (HEADER + row).encode()):
        assert "4111" not in finding.message and "6810281033098" not in finding.message


def test_sa_id_and_luhn_helpers():
    assert ins.is_sa_id("6810281033098") and not ins.is_sa_id("6810281033099")
    assert not ins.is_sa_id("8013015009087") and not ins.is_sa_id("abc")
    assert all(ins.is_sa_id(ins.fake_sa_id(Random(i))) for i in range(20))


# -- size anomaly --------------------------------------------------------------------------


def test_size_anomaly_needs_history_and_a_big_difference():
    data = payroll_csv(50)
    assert "size_anomaly" not in codes(run("p.csv", data, recent=[10, 10]))
    assert "size_anomaly" in codes(run("p.csv", data, recent=[len(data) // 10] * 6), Severity.WARN)
    assert "size_anomaly" in codes(run("p.csv", data, recent=[len(data) * 10] * 6), Severity.WARN)
    assert "size_anomaly" not in codes(run("p.csv", data, recent=[len(data)] * 6))


# -- archives and PDFs ---------------------------------------------------------------------


def test_plain_workbook_is_fine():
    assert run("l.xlsx", zip_bytes({"xl/workbook.xml": b"<x/>"}), FIN) == []


@pytest.mark.parametrize(
    "part", ["xl/vbaProject.bin", "xl/embeddings/oleObject1.bin", "xl/activeX/a.xml"]
)
def test_macros_and_embedded_objects_blocked(part):
    assert "active_content" in codes(run("l.xlsx", zip_bytes({part: b"x"}), FIN))


def test_zip_path_traversal_blocked():
    assert "archive_path_traversal" in codes(run("l.xlsx", zip_bytes({"../../evil": b"x"}), FIN))


def test_zip_bomb_blocked():
    assert "archive_bomb" in codes(
        run("l.xlsx", zip_bytes({"xl/big.xml": b"\0" * 20_000_000}), FIN)
    )


def test_external_links_held_and_corrupt_zip_blocked():
    rels = b'<Relationship TargetMode="External" Target="http://evil.example"/>'
    assert "external_links" in codes(
        run("l.xlsx", zip_bytes({"xl/_rels/workbook.xml.rels": rels}), FIN), Severity.WARN
    )
    assert "corrupt_archive" in codes(run("l.xlsx", b"PK\x03\x04garbage", FIN))


def test_pdf_with_javascript_blocked_and_with_open_action_held():
    assert "pdf_active_content" in codes(
        run("l.pdf", b"%PDF-1.7\n/JavaScript (x)\n", FIN), Severity.BLOCK
    )
    assert "pdf_auto_action" in codes(
        run("l.pdf", b"%PDF-1.7\n/OpenAction 1 0 R\n", FIN), Severity.WARN
    )
    assert run("l.pdf", b"%PDF-1.7\nplain\n", FIN) == []


def test_policy_store_rejects_bad_names(tmp_path):
    store = PolicyStore(tmp_path)
    for name in ["../x", "missing", "A"]:
        with pytest.raises(KeyError):
            store.get(name)
    assert Path(REPO / "policies").is_dir()
