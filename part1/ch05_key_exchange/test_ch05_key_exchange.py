import pytest
from cryptography.hazmat.primitives.asymmetric import ec, x25519

import key_exchange as kx


def test_modp_group_generator_has_order_q():
    assert pow(kx.MODP_G, kx.MODP_Q, kx.MODP_P) == 1


def test_ffdh_agreement():
    a, A = kx.ffdh_keypair()
    b, B = kx.ffdh_keypair()
    assert kx.ffdh_shared(a, B) == kx.ffdh_shared(b, A)


@pytest.mark.parametrize("bad", [0, 1, kx.MODP_P - 1, kx.MODP_P])
def test_ffdh_rejects_invalid_public_keys(bad):
    a, _ = kx.ffdh_keypair()
    with pytest.raises(ValueError):
        kx.ffdh_shared(a, bad)


def test_small_subgroup_forces_shared_secret_without_validation():
    # 공격자가 p-1(위수 2)을 보내면 공유 비밀은 1 또는 p-1 중 하나뿐이다
    a, _ = kx.ffdh_keypair()
    assert kx.ffdh_shared(a, kx.MODP_P - 1, validate=False) in (1, kx.MODP_P - 1)


def test_x25519_session_key():
    a, b = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    k1 = kx.x25519_session_key(a, b.public_key())
    k2 = kx.x25519_session_key(b, a.public_key())
    assert k1 == k2 and len(k1) == 32


def test_unauthenticated_dh_is_vulnerable_to_mitm():
    alice, bob, mallory = (x25519.X25519PrivateKey.generate() for _ in range(3))
    # Mallory가 양쪽에 자기 공개키를 끼워 넣는다
    k_alice = kx.x25519_session_key(alice, mallory.public_key())
    k_bob = kx.x25519_session_key(bob, mallory.public_key())
    assert k_alice != k_bob
    assert k_alice == kx.x25519_session_key(mallory, alice.public_key())
    assert k_bob == kx.x25519_session_key(mallory, bob.public_key())


def test_p256_ecdh():
    a = ec.generate_private_key(ec.SECP256R1())
    b = ec.generate_private_key(ec.SECP256R1())
    assert kx.p256_shared(a, b.public_key()) == kx.p256_shared(b, a.public_key())
