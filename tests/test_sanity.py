"""환경 구성 확인용 최소 테스트."""
import hashlib

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def test_cryptography_installed():
    major = int(cryptography.__version__.split(".")[0])
    assert major >= 44


def test_sha256_known_vector():
    # FIPS 180-2 테스트 벡터: SHA-256("abc")
    assert hashlib.sha256(b"abc").hexdigest() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_aesgcm_roundtrip():
    key = AESGCM.generate_key(bit_length=256)
    nonce = b"\x00" * 12
    ct = AESGCM(key).encrypt(nonce, b"hello", b"aad")
    assert AESGCM(key).decrypt(nonce, ct, b"aad") == b"hello"
