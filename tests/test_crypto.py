import base64
import json

import pytest

from vault import crypto
from vault.crypto import DecryptionError

RID = "a" * 32


@pytest.fixture(scope="module")
def keypair():
    return crypto.generate_keypair("hr-v1")


def seal(keypair, data=b"salary data", rid=RID, purpose="promoted"):
    return crypto.encrypt(data, keypair.public, record_id=rid, purpose=purpose)


def test_round_trip(keypair):
    blob = seal(keypair)
    assert crypto.decrypt(blob, keypair, record_id=RID, purpose="promoted") == b"salary data"


def test_ciphertext_does_not_contain_plaintext(keypair):
    assert b"salary data" not in seal(keypair)


def test_every_encryption_is_different(keypair):
    assert seal(keypair) != seal(keypair)


def test_envelope_cannot_move_to_another_record(keypair):
    with pytest.raises(DecryptionError):
        crypto.decrypt(seal(keypair), keypair, record_id="b" * 32, purpose="promoted")


def test_envelope_cannot_be_reused_for_another_purpose(keypair):
    with pytest.raises(DecryptionError):
        crypto.decrypt(seal(keypair), keypair, record_id=RID, purpose="backup")


def test_another_key_cannot_decrypt(keypair):
    other = crypto.generate_keypair("hr-v1")
    with pytest.raises(DecryptionError):
        crypto.decrypt(seal(keypair), other, record_id=RID, purpose="promoted")


def test_wrong_key_id_is_refused(keypair):
    other = crypto.generate_keypair("finance-v1")
    with pytest.raises(DecryptionError):
        crypto.decrypt(seal(keypair), other, record_id=RID, purpose="promoted")


@pytest.mark.parametrize("field", ["ciphertext", "wrapped_dek", "nonce", "wrap_nonce"])
def test_tampering_with_any_authenticated_field_is_detected(keypair, field):
    env = json.loads(seal(keypair))
    raw = bytearray(base64.b64decode(env[field]))
    raw[0] ^= 1
    env[field] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(DecryptionError):
        crypto.decrypt(json.dumps(env).encode(), keypair, record_id=RID, purpose="promoted")


@pytest.mark.parametrize("field", ["eph_x25519", "mlkem_ct"])
def test_both_halves_of_the_hybrid_are_needed(keypair, field):
    """Corrupting EITHER the classical or the post-quantum part must break decryption."""
    env = json.loads(seal(keypair))
    raw = bytearray(base64.b64decode(env[field]))
    raw[3] ^= 1
    env[field] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(DecryptionError):
        crypto.decrypt(json.dumps(env).encode(), keypair, record_id=RID, purpose="promoted")


@pytest.mark.parametrize("blob", [b"", b"not json", b"{}", b'{"v": 99}', b"[1,2,3]"])
def test_garbage_input_raises_the_same_generic_error(keypair, blob):
    with pytest.raises(DecryptionError, match="cannot decrypt"):
        crypto.decrypt(blob, keypair, record_id=RID, purpose="promoted")


@pytest.mark.parametrize("bad", ["../etc", "UPPER", "", "a/b", "x" * 65, "-lead"])
def test_key_ids_cannot_escape_the_key_directory(bad):
    with pytest.raises(ValueError):
        crypto.validate_key_id(bad)


def test_envelope_key_id_reads_the_header(keypair):
    assert crypto.envelope_key_id(seal(keypair)) == "hr-v1"
    with pytest.raises(DecryptionError):
        crypto.envelope_key_id(b"nope")


def test_key_bundles_round_trip_through_json(keypair):
    assert crypto.PublicBundle.from_json(keypair.public.to_json()) == keypair.public
    assert crypto.PrivateBundle.from_json(keypair.to_json()) == keypair


def test_unsupported_key_type_is_refused():
    with pytest.raises(ValueError):
        crypto.PublicBundle.from_json(json.dumps({"kem": "rsa", "key_id": "x"}))
