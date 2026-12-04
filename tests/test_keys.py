import os
import stat

import pytest

from vault.crypto import DecryptionError
from vault.keys import PrivateKeyStore, PublicKeyring

N = 2**12


@pytest.fixture
def store(tmp_path):
    return PrivateKeyStore(tmp_path / "priv", tmp_path / "pub", "a-long-passphrase", scrypt_n=N)


def test_generate_and_load(store):
    store.generate("hr-v1")
    assert store.load("hr-v1").key_id == "hr-v1"


def test_refuses_to_overwrite_an_existing_key(store):
    store.generate("hr-v1")
    with pytest.raises(FileExistsError):
        store.generate("hr-v1")


def test_wrong_passphrase_cannot_unlock(store, tmp_path):
    store.generate("hr-v1")
    attacker = PrivateKeyStore(tmp_path / "priv", tmp_path / "pub", "wrong-passphrase!", scrypt_n=N)
    with pytest.raises(DecryptionError):
        attacker.load("hr-v1")


def test_missing_key_looks_the_same_as_wrong_passphrase(store):
    with pytest.raises(DecryptionError):
        store.load("nope-v1")


def test_empty_passphrase_is_refused(tmp_path):
    with pytest.raises(ValueError):
        PrivateKeyStore(tmp_path / "p", tmp_path / "q", "")


def test_private_key_file_is_owner_only(store):
    store.generate("hr-v1")
    mode = stat.S_IMODE(os.stat(store.directory / "hr-v1.key.json").st_mode)
    assert mode == 0o600


def test_private_key_file_holds_no_raw_key_material(store):
    public = store.generate("hr-v1")
    text = (store.directory / "hr-v1.key.json").read_bytes()
    assert b"x25519_private" not in text and public.x25519.hex().encode() not in text


def test_destroy_removes_both_halves(store):
    store.generate("hr-v1")
    store.destroy("hr-v1")
    assert not store.exists("hr-v1")
    with pytest.raises(KeyError):
        PublicKeyring(store.public_directory).get("hr-v1")
    store.destroy("hr-v1")  # destroying twice is harmless


def test_public_keyring_is_read_only_and_checks_ids(store):
    store.generate("hr-v1")
    ring = PublicKeyring(store.public_directory)
    assert ring.get("hr-v1").key_id == "hr-v1"
    with pytest.raises(ValueError):
        ring.get("../priv/hr-v1.key")
