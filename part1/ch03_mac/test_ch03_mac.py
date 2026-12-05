import hashlib
import hmac as std_hmac
import os

import pytest

import mac


def test_hmac_matches_stdlib_and_verifies():
    key, msg = os.urandom(32), b"transfer 100 to bob"
    tag = mac.hmac_tag(key, msg)
    assert tag == std_hmac.new(key, msg, hashlib.sha256).digest()
    assert mac.hmac_verify(key, msg, tag)
    assert not mac.hmac_verify(key, b"transfer 900 to bob", tag)
    assert not mac.hmac_verify(os.urandom(32), msg, tag)


def test_replay_is_rejected():
    key = os.urandom(32)
    alice, bob = mac.ReplayProtectedChannel(key), mac.ReplayProtectedChannel(key)
    pkt = alice.send(b"hi")
    assert bob.receive(*pkt) == b"hi"
    with pytest.raises(ValueError):
        bob.receive(*pkt)


def test_length_extension_breaks_naive_mac():
    key = os.urandom(16)
    msg = b"user=alice&role=user"
    tag = mac.naive_mac(key, msg)
    forged_msg, forged_tag = mac.length_extension_forge(msg, tag, len(key), b"&role=admin")
    assert forged_msg.endswith(b"&role=admin")
    assert mac.naive_mac(key, forged_msg) == forged_tag  # 위조 성공
    # HMAC은 같은 공격에 안전하다
    assert mac.hmac_tag(key, forged_msg) != forged_tag
