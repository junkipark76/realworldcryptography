import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa, x25519

import asymmetric_hybrid as ah


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_textbook_rsa_is_malleable(rsa_key):
    pub = rsa_key.public_key()
    m = 1000
    c = ah.textbook_encrypt(pub, m)
    assert ah.textbook_decrypt(rsa_key, c) == m
    assert ah.textbook_decrypt(rsa_key, ah.textbook_multiply(pub, c, 3)) == 3000
    assert ah.textbook_encrypt(pub, m) == c  # 결정적: 같은 평문 -> 같은 암호문


def test_rsa_oaep(rsa_key):
    pub = rsa_key.public_key()
    c1, c2 = ah.rsa_oaep_encrypt(pub, b"key"), ah.rsa_oaep_encrypt(pub, b"key")
    assert c1 != c2  # 무작위화된 패딩
    assert ah.rsa_oaep_decrypt(rsa_key, c1) == b"key"
    with pytest.raises(ValueError):
        ah.rsa_oaep_encrypt(pub, os.urandom(256))  # 긴 메시지는 직접 못 담는다 -> 하이브리드 필요


def test_hybrid_encryption_large_message():
    bob = x25519.X25519PrivateKey.generate()
    msg = os.urandom(100_000)
    blob = ah.hybrid_encrypt(bob.public_key(), msg, b"ctx")
    assert ah.hybrid_decrypt(bob, blob, b"ctx") == msg
    with pytest.raises(InvalidTag):
        ah.hybrid_decrypt(x25519.X25519PrivateKey.generate(), blob, b"ctx")
