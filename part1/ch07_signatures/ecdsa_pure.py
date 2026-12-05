"""순수 Python ECDSA (P-256, 학습용)와 nonce 재사용 공격.

상수 시간이 아니므로 실제로 쓰면 안 된다.
"""
import hashlib

# NIST P-256 (secp256r1) 파라미터
p = 2**256 - 2**224 + 2**192 + 2**96 - 1
a = p - 3
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
INF = None  # 무한원점


def on_curve(P) -> bool:
    if P is INF:
        return True
    x, y = P
    return (y * y - (x**3 + a * x + b)) % p == 0


def add(P1, P2):
    if P1 is INF:
        return P2
    if P2 is INF:
        return P1
    (x1, y1), (x2, y2) = P1, P2
    if x1 == x2 and (y1 + y2) % p == 0:
        return INF
    if P1 == P2:
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def mul(k: int, P=G):
    R = INF
    while k:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


def _z(msg: bytes) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big")


def sign(d: int, msg: bytes, k: int) -> tuple[int, int]:
    """k(nonce)를 밖에서 받는다: 재사용/편향이 얼마나 위험한지 보여 주기 위해서."""
    r = mul(k)[0] % n
    s = pow(k, -1, n) * (_z(msg) + r * d) % n
    return r, s


def verify(Q, msg: bytes, sig: tuple[int, int]) -> bool:
    r, s = sig
    if not (0 < r < n and 0 < s < n):
        return False
    w = pow(s, -1, n)
    X = add(mul(_z(msg) * w % n), mul(r * w % n, Q))
    return X is not INF and X[0] % n == r


def recover_key_from_nonce_reuse(m1: bytes, sig1, m2: bytes, sig2) -> int:
    """같은 k로 서명된 두 메시지에서 개인키 d를 복원한다 (PS3 사건)."""
    (r, s1), (_, s2) = sig1, sig2
    z1, z2 = _z(m1), _z(m2)
    k = (z1 - z2) * pow(s1 - s2, -1, n) % n
    return (s1 * k - z1) * pow(r, -1, n) % n
