import pytest
from cryptography.exceptions import InvalidSignature

import post_quantum as pq


@pytest.mark.parametrize("n,factors", [(15, {3, 5}), (21, {3, 7}), (3233, {53, 61})])
def test_shor_factoring_via_order_finding(n, factors):
    assert set(pq.shor_classical(n)) == factors


def test_lamport_sign_verify():
    sk, pk = pq.lamport_keygen()
    sig = pq.lamport_sign(sk, b"hello")
    assert pq.lamport_verify(pk, b"hello", sig)
    assert not pq.lamport_verify(pk, b"hellp", sig)


def test_lamport_key_reuse_enables_forgery():
    sk, pk = pq.lamport_keygen()
    sigs = [(m, pq.lamport_sign(sk, m)) for m in (f"msg{i}".encode() for i in range(12))]
    # 서명 12개면 256비트 각 위치의 두 비밀값이 거의 모두 노출된다
    for i in range(1000):
        target = f"forged {i}".encode()
        forged = pq.lamport_forge_after_reuse(sigs, target)
        if forged:
            assert pq.lamport_verify(pk, target, forged)
            return
    pytest.fail("위조 실패")


def test_wots_sign_verify():
    sk, pk = pq.wots_keygen()
    digits = pq.wots_digits(pq.msg_digits(b"hi"))
    assert len(digits) == 67
    sig = pq.wots_sign_digits(sk, digits)
    assert pq.wots_verify_digits(pk, digits, sig)


def test_wots_checksum_blocks_raising_attack():
    sk, pk = pq.wots_keygen()
    d = pq.msg_digits(b"pay 10")
    i = next(k for k, x in enumerate(d) if x < 15)
    d2 = d[:i] + [d[i] + 1] + d[i + 1:]  # 숫자 하나를 올린 다른 다이제스트

    # 체크섬이 없으면 서명에서 체인을 한 칸 더 진행해 위조 성공
    sig = pq.wots_sign_digits(sk, d)
    assert pq.wots_verify_digits(pk[:64], d2, pq.wots_raise(sig, d, d2))

    # 체크섬이 있으면 다이제스트를 올리면 체크섬이 내려가야 하므로 위조 불가
    full, full2 = pq.wots_digits(d), pq.wots_digits(d2)
    sig = pq.wots_sign_digits(sk, full)
    assert any(b < a for a, b in zip(full, full2))
    raised = [pq._chain(s, max(nd - od, 0), od) for s, od, nd in zip(sig, full, full2)]
    assert not pq.wots_verify_digits(pk, full2, raised)


def test_merkle_signature_scheme():
    signer = pq.MerkleSigner(height=2)
    sigs = [signer.sign(f"m{i}".encode()) for i in range(4)]
    assert all(pq.merkle_sig_verify(signer.root, f"m{i}".encode(), s) for i, s in enumerate(sigs))
    assert len({s["idx"] for s in sigs}) == 4  # 매번 다른 일회용 키
    assert not pq.merkle_sig_verify(signer.root, b"other", sigs[0])
    with pytest.raises(RuntimeError):
        signer.sign(b"too many")


def test_lwe_encryption():
    s, pk = pq.lwe_keygen()
    bits = [1, 0, 1, 1, 0, 0, 1, 0]
    assert [pq.lwe_decrypt(s, pq.lwe_encrypt(pk, b)) for b in bits] == bits


def test_lwe_without_noise_is_linear_algebra():
    s, (A, b) = pq.lwe_keygen(noise=False)
    assert pq.solve_mod_q(A, b) == s
    s2, (A2, b2) = pq.lwe_keygen(noise=True)
    assert pq.solve_mod_q(A2[:pq.LWE_N], b2[:pq.LWE_N]) != s2  # 오차가 섞이면 같은 방법이 실패


def test_mlkem768():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")
    a, b, ct = pq.mlkem_roundtrip()
    assert a == b and len(a) == 32 and len(ct) == 1088


def test_mldsa65():
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    pk, sig = pq.mldsa_sign_verify(b"quantum-safe")
    pk.verify(sig, b"quantum-safe")
    assert len(sig) == 3309
    with pytest.raises(InvalidSignature):
        pk.verify(sig, b"tampered")
