"""7장 서명과 영지식 증명 예제."""
import hashlib
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from key_exchange import MODP_G as G, MODP_P as P, MODP_Q as Q


# --- 표준 서명 알고리즘 (라이브러리) ------------------------------------------
def ed25519_demo(msg: bytes):
    sk = ed25519.Ed25519PrivateKey.generate()
    return sk.public_key(), sk.sign(msg)  # 결정적 서명, 해시 내장


def ecdsa_p256_sign(sk: ec.EllipticCurvePrivateKey, msg: bytes) -> bytes:
    return sk.sign(msg, ec.ECDSA(hashes.SHA256()))


def ecdsa_p256_verify(pk: ec.EllipticCurvePublicKey, msg: bytes, sig: bytes) -> None:
    pk.verify(sig, msg, ec.ECDSA(hashes.SHA256()))


PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def rsa_pss_sign(sk: rsa.RSAPrivateKey, msg: bytes) -> bytes:
    return sk.sign(msg, PSS, hashes.SHA256())


def rsa_pss_verify(pk: rsa.RSAPublicKey, msg: bytes, sig: bytes) -> None:
    pk.verify(sig, msg, PSS, hashes.SHA256())


# --- 슈노르 식별 프로토콜 (대화형 영지식 증명) --------------------------------
# 증명자는 Y = g^x 의 x를 안다는 사실을 x를 드러내지 않고 증명한다.
class SchnorrProver:
    def __init__(self, x: int):
        self.x = x

    def commit(self) -> int:
        self.k = secrets.randbelow(Q - 1) + 1
        return pow(G, self.k, P)  # R = g^k

    def respond(self, c: int) -> int:
        return (self.k + c * self.x) % Q  # s = k + c*x


def schnorr_check(Y: int, R: int, c: int, s: int) -> bool:
    return pow(G, s, P) == R * pow(Y, c, P) % P  # g^s == R * Y^c


# --- 피아트-샤미르 변환 -> 슈노르 서명 ---------------------------------------
def _challenge(R: int, Y: int, msg: bytes) -> int:
    data = R.to_bytes(256, "big") + Y.to_bytes(256, "big") + msg
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % Q


def schnorr_keygen() -> tuple[int, int]:
    x = secrets.randbelow(Q - 1) + 1
    return x, pow(G, x, P)


def schnorr_sign(x: int, msg: bytes) -> tuple[int, int]:
    k = secrets.randbelow(Q - 1) + 1
    R = pow(G, k, P)
    c = _challenge(R, pow(G, x, P), msg)  # 검증자의 무작위 도전값을 해시로 대체
    return R, (k + c * x) % Q


def schnorr_verify(Y: int, msg: bytes, sig: tuple[int, int]) -> bool:
    R, s = sig
    return schnorr_check(Y, R, _challenge(R, Y, msg), s)
