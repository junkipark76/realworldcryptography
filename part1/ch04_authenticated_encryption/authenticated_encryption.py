"""4장 인증 암호화 예제."""
import os

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

BLOCK = 16


# --- 패딩 (PKCS#7) --------------------------------------------------------
def pkcs7_pad(data: bytes) -> bytes:
    n = BLOCK - len(data) % BLOCK
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes) -> bytes:
    n = data[-1] if data else 0
    if not 1 <= n <= BLOCK or data[-n:] != bytes([n]) * n:
        raise ValueError("잘못된 패딩")
    return data[:-n]


# --- ECB: 같은 평문 블록 -> 같은 암호문 블록 (쓰지 말 것) -------------------
def aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(pkcs7_pad(data)) + enc.finalize()


# --- AES-CBC-HMAC: Encrypt-then-MAC -----------------------------------------
def _mac(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def cbc_hmac_encrypt(enc_key: bytes, mac_key: bytes, plaintext: bytes) -> bytes:
    iv = os.urandom(BLOCK)  # 예측 불가능한 IV
    enc = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    body = iv + enc.update(pkcs7_pad(plaintext)) + enc.finalize()
    return body + _mac(mac_key, body)


def cbc_hmac_decrypt(enc_key: bytes, mac_key: bytes, blob: bytes) -> bytes:
    body, tag = blob[:-32], blob[-32:]
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(body)
    h.verify(tag)  # 복호화 전에 먼저 검증 (상수 시간, 실패 시 InvalidSignature)
    iv, ct = body[:BLOCK], body[BLOCK:]
    dec = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    return pkcs7_unpad(dec.update(ct) + dec.finalize())


# --- AEAD: AES-GCM / ChaCha20-Poly1305 ------------------------------------
def gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def gcm_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def chacha_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def chacha_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], aad)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))
