import hashlib
import os

import pytest

import hash_functions as hf
import sha256_pure


@pytest.mark.parametrize("n", [0, 1, 55, 56, 63, 64, 65, 200])
def test_pure_sha256_matches_hashlib(n):
    data = os.urandom(n)
    assert sha256_pure.sha256(data) == hashlib.sha256(data).digest()


def test_sha256_avalanche():
    a = int.from_bytes(hashlib.sha256(b"hello").digest(), "big")
    b = int.from_bytes(hashlib.sha256(b"hellp").digest(), "big")
    assert 90 < bin(a ^ b).count("1") < 166  # 약 절반의 비트가 바뀐다


def test_commitment():
    c, nonce = hf.commit(b"heads")
    assert hf.verify_commitment(c, b"heads", nonce)
    assert not hf.verify_commitment(c, b"tails", nonce)


def test_tuple_hash_removes_ambiguity():
    assert hf.naive_concat_hash(b"ab", b"c") == hf.naive_concat_hash(b"a", b"bc")
    assert hf.tuple_hash(b"ab", b"c") != hf.tuple_hash(b"a", b"bc")


def test_birthday_collision_on_truncated_hash():
    a, b = hf.find_truncated_collision(24)  # 약 2^12번 시도면 충분
    assert a != b and hf.truncated_hash(a, 24) == hf.truncated_hash(b, 24)


def test_xof_prefix_property():
    assert hf.xof(b"seed", 64)[:16] == hf.xof(b"seed", 16)


def test_password_hashing():
    stored = hf.hash_password("correct horse")
    assert hf.verify_password("correct horse", stored)
    assert not hf.verify_password("wrong", stored)
    assert stored != hf.hash_password("correct horse")  # salt가 다르다
