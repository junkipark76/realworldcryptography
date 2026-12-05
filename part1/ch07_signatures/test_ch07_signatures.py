import secrets

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import ecdsa_pure
import signatures as sg


def test_ed25519():
    pk, sig = sg.ed25519_demo(b"hello")
    pk.verify(sig, b"hello")
    with pytest.raises(InvalidSignature):
        pk.verify(sig, b"hellO")


def test_ecdsa_p256():
    sk = ec.generate_private_key(ec.SECP256R1())
    sig = sg.ecdsa_p256_sign(sk, b"msg")
    sg.ecdsa_p256_verify(sk.public_key(), b"msg", sig)
    with pytest.raises(InvalidSignature):
        sg.ecdsa_p256_verify(sk.public_key(), b"msg2", sig)


def test_rsa_pss():
    sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sig = sg.rsa_pss_sign(sk, b"msg")
    sg.rsa_pss_verify(sk.public_key(), b"msg", sig)
    with pytest.raises(InvalidSignature):
        sg.rsa_pss_verify(sk.public_key(), b"msg2", sig)


def test_schnorr_identification_protocol():
    x, Y = sg.schnorr_keygen()
    prover = sg.SchnorrProver(x)
    R = prover.commit()
    c = secrets.randbelow(sg.Q)  # 검증자의 무작위 도전
    assert sg.schnorr_check(Y, R, c, prover.respond(c))
    # x를 모르는 사기꾼은 도전값을 미리 알 때만 통과할 수 있다
    assert not sg.schnorr_check(Y, R, c, secrets.randbelow(sg.Q))


def test_schnorr_signature_fiat_shamir():
    x, Y = sg.schnorr_keygen()
    sig = sg.schnorr_sign(x, b"msg")
    assert sg.schnorr_verify(Y, b"msg", sig)
    assert not sg.schnorr_verify(Y, b"msg2", sig)


def test_pure_ecdsa_curve_and_public_key_match_library():
    assert ecdsa_pure.on_curve(ecdsa_pure.G)
    assert ecdsa_pure.mul(ecdsa_pure.n) is ecdsa_pure.INF
    d = secrets.randbelow(ecdsa_pure.n - 1) + 1
    nums = ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers()
    assert ecdsa_pure.mul(d) == (nums.x, nums.y)


def test_pure_ecdsa_signature_verified_by_library():
    d = secrets.randbelow(ecdsa_pure.n - 1) + 1
    k = secrets.randbelow(ecdsa_pure.n - 1) + 1
    r, s = ecdsa_pure.sign(d, b"interop", k)
    assert ecdsa_pure.verify(ecdsa_pure.mul(d), b"interop", (r, s))
    pk = ec.derive_private_key(d, ec.SECP256R1()).public_key()
    pk.verify(encode_dss_signature(r, s), b"interop", ec.ECDSA(hashes.SHA256()))


def test_ecdsa_nonce_reuse_leaks_private_key():
    d = secrets.randbelow(ecdsa_pure.n - 1) + 1
    k = secrets.randbelow(ecdsa_pure.n - 1) + 1  # 실수로 재사용되는 nonce
    sig1 = ecdsa_pure.sign(d, b"game update 1", k)
    sig2 = ecdsa_pure.sign(d, b"game update 2", k)
    assert sig1[0] == sig2[0]  # 같은 r이 노출된다
    assert ecdsa_pure.recover_key_from_nonce_reuse(b"game update 1", sig1, b"game update 2", sig2) == d
