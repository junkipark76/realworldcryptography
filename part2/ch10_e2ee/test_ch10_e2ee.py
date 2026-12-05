import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519

import e2ee


def test_fingerprint_is_symmetric_and_detects_mitm():
    a, b, m = (e2ee.raw(x25519.X25519PrivateKey.generate().public_key()) for _ in range(3))
    assert e2ee.fingerprint(a, b) == e2ee.fingerprint(b, a)
    # 중간자가 있으면 Alice는 (a, m), Bob은 (m, b)를 보게 되어 숫자가 다르다
    assert e2ee.fingerprint(a, m) != e2ee.fingerprint(m, b)


def test_tofu_warns_on_key_change():
    store = e2ee.TofuStore()
    assert store.check("bob", b"k1") == "new"
    assert store.check("bob", b"k1") == "ok"
    assert store.check("bob", b"k2") == "changed"


def test_x3dh_agreement_and_opk_is_consumed():
    bob = e2ee.PrekeyBundleOwner()
    bundle = bob.bundle()
    alice_ik = x25519.X25519PrivateKey.generate()
    sk_a, ad_a, header = e2ee.x3dh_initiate(alice_ik, bundle)
    sk_b, ad_b = e2ee.x3dh_respond(bob, header)
    assert sk_a == sk_b and ad_a == ad_b
    with pytest.raises(KeyError):  # 같은 일회용 사전 키로 재생 불가
        e2ee.x3dh_respond(bob, header)


def test_x3dh_rejects_forged_signed_prekey():
    bob = e2ee.PrekeyBundleOwner()
    bundle = bob.bundle()
    bundle["spk"] = e2ee.raw(x25519.X25519PrivateKey.generate().public_key())  # 서버가 사전 키 바꿔치기
    with pytest.raises(InvalidSignature):
        e2ee.x3dh_initiate(x25519.X25519PrivateKey.generate(), bundle)


def test_double_ratchet_conversation():
    alice, bob = e2ee.start_session()
    for i in range(3):
        h, c = alice.encrypt(f"a{i}".encode())
        assert bob.decrypt(h, c) == f"a{i}".encode()
        h, c = bob.encrypt(f"b{i}".encode())
        assert alice.decrypt(h, c) == f"b{i}".encode()


def test_double_ratchet_out_of_order():
    alice, bob = e2ee.start_session()
    msgs = [alice.encrypt(f"m{i}".encode()) for i in range(4)]
    for i in (2, 0, 3, 1):
        assert bob.decrypt(*msgs[i]) == f"m{i}".encode()


def test_forward_secrecy_old_message_keys_are_gone():
    alice, bob = e2ee.start_session()
    h, c = alice.encrypt(b"secret")
    bob.decrypt(h, c)
    with pytest.raises(Exception):  # 메시지 키는 사용 후 폐기 -> 같은 메시지를 다시 풀 수 없음
        bob.decrypt(h, c)


def test_post_compromise_security():
    alice, bob = e2ee.start_session()
    bob.decrypt(*alice.encrypt(b"hi"))
    # 공격자가 이 시점의 Alice 상태(송신 체인 키)를 훔쳤다고 가정
    stolen_cks = alice.cks
    alice.decrypt(*bob.encrypt(b"hi back"))  # Bob의 새 DH 키 -> 루트 키 갱신
    h, c = alice.encrypt(b"after healing")
    _, mk = e2ee.kdf_ck(stolen_cks)
    with pytest.raises(InvalidTag):
        e2ee._dec(mk, c, alice.ad + repr(sorted(h.items())).encode())
    assert bob.decrypt(h, c) == b"after healing"


def test_tampered_header_rejected():
    alice, bob = e2ee.start_session()
    h, c = alice.encrypt(b"x")
    h = dict(h, pn=5)
    with pytest.raises(InvalidTag):
        bob.decrypt(h, c)
