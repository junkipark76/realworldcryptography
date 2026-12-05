import os

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import authenticated_encryption as ae


@pytest.mark.parametrize("n", [0, 1, 15, 16, 17])
def test_pkcs7_roundtrip(n):
    data = os.urandom(n)
    padded = ae.pkcs7_pad(data)
    assert len(padded) % 16 == 0 and ae.pkcs7_unpad(padded) == data


def test_ecb_leaks_patterns():
    ct = ae.aes_ecb_encrypt(os.urandom(16), b"A" * 32)
    assert ct[:16] == ct[16:32]


def test_cbc_hmac_roundtrip_and_tamper():
    ek, mk = os.urandom(16), os.urandom(32)
    blob = ae.cbc_hmac_encrypt(ek, mk, b"attack at dawn")
    assert ae.cbc_hmac_decrypt(ek, mk, blob) == b"attack at dawn"
    tampered = bytearray(blob)
    tampered[0] ^= 1  # IV의 한 비트를 바꾸면 평문 첫 비트가 바뀐다 -> MAC이 막는다
    with pytest.raises(InvalidSignature):
        ae.cbc_hmac_decrypt(ek, mk, bytes(tampered))


@pytest.mark.parametrize(
    "enc,dec,klen",
    [(ae.gcm_encrypt, ae.gcm_decrypt, 32), (ae.chacha_encrypt, ae.chacha_decrypt, 32)],
)
def test_aead_roundtrip_aad_and_tamper(enc, dec, klen):
    key = os.urandom(klen)
    blob = enc(key, b"secret", b"header")
    assert dec(key, blob, b"header") == b"secret"
    with pytest.raises(InvalidTag):
        dec(key, blob, b"other header")
    with pytest.raises(InvalidTag):
        dec(key, blob[:-1] + bytes([blob[-1] ^ 1]), b"header")


def test_gcm_nonce_reuse_leaks_xor_of_plaintexts():
    key, nonce = os.urandom(16), os.urandom(12)
    p1, p2 = b"pay alice $100", b"pay mallory $9"
    c1 = AESGCM(key).encrypt(nonce, p1, None)
    c2 = AESGCM(key).encrypt(nonce, p2, None)
    assert ae.xor(c1, c2)[: len(p1)] == ae.xor(p1, p2)
