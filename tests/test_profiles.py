import json

import pytest

from vault import crypto
from vault.crypto import DecryptionError, PublicBundle
from vault.keys import PrivateKeyStore, PublicKeyring

RID = "b" * 32


@pytest.fixture(scope="module")
def std():
    return crypto.generate_keypair("hr-v1", "standard")


@pytest.fixture(scope="module")
def cnsa():
    return crypto.generate_keypair("hr-v1", "cnsa2")


def test_default_profile_is_cnsa2():
    assert crypto.DEFAULT_PROFILE == "cnsa2"
    assert crypto.generate_keypair("hr-v1").public.kem == crypto.KEM_NAME_CNSA2


@pytest.mark.parametrize("name", ["standard", "cnsa2"])
def test_round_trip_each_profile(name):
    kp = crypto.generate_keypair("hr-v1", name)
    blob = crypto.encrypt(b"x" * 100, kp.public, record_id=RID, purpose="p")
    assert crypto.decrypt(blob, kp, record_id=RID, purpose="p") == b"x" * 100
    assert json.loads(blob)["kem"] == crypto.resolve_profile(name).name


def test_cnsa2_uses_1024_sizes(std, cnsa):
    assert len(cnsa.public.mlkem_ek) == 1568
    assert len(std.public.mlkem_ek) == 1184


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        crypto.generate_keypair("hr-v1", "rot13")


def test_cross_profile_envelope_rejected(std, cnsa):
    blob = crypto.encrypt(b"data", std.public, record_id=RID, purpose="p")
    with pytest.raises(DecryptionError):
        crypto.decrypt(blob, cnsa, record_id=RID, purpose="p")


def test_downgrade_header_edit_rejected(cnsa):
    env = json.loads(crypto.encrypt(b"data", cnsa.public, record_id=RID, purpose="p"))
    env["kem"] = crypto.KEM_NAME
    with pytest.raises(DecryptionError):
        crypto.decrypt(json.dumps(env).encode(), cnsa, record_id=RID, purpose="p")


def test_legacy_public_key_without_change_still_loads(std):
    bundle = PublicBundle.from_json(std.public.to_json())
    assert bundle.kem == crypto.KEM_NAME


def test_unsupported_kem_in_key_file_rejected(cnsa):
    raw = json.loads(cnsa.public.to_json())
    raw["kem"] = "RSA-2048"
    with pytest.raises(ValueError):
        PublicBundle.from_json(json.dumps(raw))


def test_old_and_new_keys_coexist_in_store(tmp_path):
    old = PrivateKeyStore(
        tmp_path / "p", tmp_path / "pub", "pass-phrase-123", scrypt_n=2**10, profile="standard"
    )
    new = PrivateKeyStore(tmp_path / "p", tmp_path / "pub", "pass-phrase-123", scrypt_n=2**10)
    old.generate("hr-v1")
    new.generate("finance-v1")
    ring = PublicKeyring(tmp_path / "pub")
    assert ring.get("hr-v1").kem == crypto.KEM_NAME
    assert ring.get("finance-v1").kem == crypto.KEM_NAME_CNSA2
    blob = crypto.encrypt(b"old", ring.get("hr-v1"), record_id=RID, purpose="p")
    assert crypto.decrypt(blob, new.load("hr-v1"), record_id=RID, purpose="p") == b"old"
