"""6장 비대칭 암호화와 하이브리드 암호화 예제."""
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# --- 교과서 RSA: 패딩 없는 RSA는 가변적(malleable)이다 ----------------------
def textbook_encrypt(pub: rsa.RSAPublicKey, m: int) -> int:
    n = pub.public_numbers()
    return pow(m, n.e, n.n)


def textbook_decrypt(priv: rsa.RSAPrivateKey, c: int) -> int:
    return pow(c, priv.private_numbers().d, priv.public_key().public_numbers().n)


def textbook_multiply(pub: rsa.RSAPublicKey, c: int, k: int) -> int:
    """키 없이 암호문을 바꿔 평문을 k배로 만든다: (k^e * m^e) = (k*m)^e."""
    n = pub.public_numbers()
    return c * pow(k, n.e, n.n) % n.n


# --- RSA-OAEP -------------------------------------------------------------
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_oaep_encrypt(pub: rsa.RSAPublicKey, msg: bytes) -> bytes:
    return pub.encrypt(msg, OAEP)


def rsa_oaep_decrypt(priv: rsa.RSAPrivateKey, ct: bytes) -> bytes:
    return priv.decrypt(ct, OAEP)


# --- 하이브리드 암호화 (ECIES 방식: X25519 + HKDF + AES-GCM) ------------------
def _raw(pub: x25519.X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=b"rwc-ch06 ecies" + eph_pub + recipient_pub).derive(shared)


def hybrid_encrypt(recipient: x25519.X25519PublicKey, msg: bytes, aad: bytes = b"") -> bytes:
    """임시 키로 키 교환 -> 대칭 키 유도 -> AEAD로 본문 암호화. 출력: eph_pub(32) | nonce(12) | ct."""
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = _raw(eph.public_key())
    key = _derive(eph.exchange(recipient), eph_pub, _raw(recipient))
    nonce = os.urandom(12)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, msg, aad)


def hybrid_decrypt(priv: x25519.X25519PrivateKey, blob: bytes, aad: bytes = b"") -> bytes:
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    key = _derive(shared, eph_pub, _raw(priv.public_key()))
    return AESGCM(key).decrypt(nonce, ct, aad)
