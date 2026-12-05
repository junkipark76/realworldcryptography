import os

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_failures as cf


def test_padding_oracle_decrypts_without_key():
    key = os.urandom(16)
    secret = b"Attack at dawn! The password is hunter2."
    blob = cf.cbc_encrypt(key, os.urandom(16), secret)
    assert cf.padding_oracle_attack(blob, cf.make_padding_oracle(key)) == secret


def test_ctr_nonce_reuse_leaks_plaintext():
    key, nonce = os.urandom(16), os.urandom(16)
    p1, p2 = b"GET /index.html HTTP/1.1", b"password=correcthorse!!!"
    c1, c2 = cf.ctr_encrypt(key, nonce, p1), cf.ctr_encrypt(key, nonce, p2)
    assert cf.recover_with_known_plaintext(c1, p1, c2) == p2


def test_gcm_nonce_reuse_same_keystream():
    key, nonce = AESGCM.generate_key(128), os.urandom(12)
    p1, p2 = b"A" * 32, b"top secret message, do not leak"
    c1 = AESGCM(key).encrypt(nonce, p1, None)[:-16]
    c2 = AESGCM(key).encrypt(nonce, p2, None)[:-16]
    assert cf.recover_with_known_plaintext(c1, p1, c2) == p2


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(65537, 2048)


def test_jwt_normal_flow(rsa_key):
    token = cf.jwt_sign_rs256(rsa_key, {"sub": "alice", "admin": False})
    assert cf.jwt_verify_naive(token, cf.pem(rsa_key.public_key()))["sub"] == "alice"
    assert cf.jwt_verify_pinned(token, rsa_key.public_key())["sub"] == "alice"


def test_jwt_alg_none_bypass(rsa_key):
    token = cf.forge_alg_none({"sub": "mallory", "admin": True})
    assert cf.jwt_verify_naive(token, cf.pem(rsa_key.public_key()))["admin"] is True
    with pytest.raises(ValueError):
        cf.jwt_verify_pinned(token, rsa_key.public_key())


def test_jwt_key_confusion(rsa_key):
    pub_pem = cf.pem(rsa_key.public_key())
    token = cf.forge_hs256_with_public_key(pub_pem, {"sub": "mallory", "admin": True})
    assert cf.jwt_verify_naive(token, pub_pem)["admin"] is True
    with pytest.raises(ValueError):
        cf.jwt_verify_pinned(token, rsa_key.public_key())


def test_shared_prime_rsa_keys_are_factored():
    a, b, c = (rsa.generate_private_key(65537, 1024).private_numbers() for _ in range(3))
    shared = a.p  # 부팅 직후 엔트로피 부족으로 같은 소수가 생성됐다고 가정
    n1, n2, n3 = shared * a.q, shared * b.q, c.p * c.q
    found = cf.factor_shared_primes([n1, n2, n3])
    assert set(found) == {n1, n2} and n3 not in found
    # 복원한 개인키로 실제 서명까지 위조 가능
    p, q = found[n2]
    key = cf.private_key_from_factors(p, q)
    sig = key.sign(b"owned", padding.PKCS1v15(), cf.hashes.SHA256())
    key.public_key().verify(sig, b"owned", padding.PKCS1v15(), cf.hashes.SHA256())
    assert key.public_key().public_numbers().n == n2
