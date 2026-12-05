"""16장 암호가 실패할 때 예제: 올바른 기본 요소를 잘못 쓰면 생기는 대표적 사고들.

- 인증 없는 CBC + 패딩 오류 메시지 -> 패딩 오라클로 평문 전체 복호화
- AES-GCM/CTR nonce 재사용 -> 키스트림 재사용으로 평문 노출
- JWT 알고리즘 혼동 (alg=none, RS256 공개키로 HS256 서명)
- 나쁜 난수로 RSA 소수 공유 -> GCD 한 번으로 인수분해
"""
import base64
import hashlib
import hmac
import json
import math

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from authenticated_encryption import BLOCK, pkcs7_pad, pkcs7_unpad  # 4장


# --- 패딩 오라클 공격 (Vaudenay, 2002) --------------------------------------------
def cbc_encrypt(key: bytes, iv: bytes, pt: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + enc.update(pkcs7_pad(pt)) + enc.finalize()


def make_padding_oracle(key: bytes):
    """서버가 '패딩 오류'와 '그 외 오류'를 구분해 응답하는 상황 (오류 메시지, 응답 시간 등)."""
    def oracle(blob: bytes) -> bool:
        iv, ct = blob[:BLOCK], blob[BLOCK:]
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        try:
            pkcs7_unpad(dec.update(ct) + dec.finalize())
            return True
        except ValueError:
            return False
    return oracle


def padding_oracle_attack(blob: bytes, oracle) -> bytes:
    """키 없이 오라클만으로 블록마다 최대 256*16번 질의해 평문을 복원한다."""
    blocks = [blob[i:i + BLOCK] for i in range(0, len(blob), BLOCK)]
    plaintext = b""
    for prev, cur in zip(blocks, blocks[1:]):
        inter = bytearray(BLOCK)  # D_k(cur): 복호화 직후, 이전 블록과 XOR하기 전 값
        for pad in range(1, BLOCK + 1):
            pos = BLOCK - pad
            for guess in range(256):
                forged = bytearray(BLOCK)
                for j in range(pos + 1, BLOCK):
                    forged[j] = inter[j] ^ pad
                forged[pos] = guess
                if not oracle(bytes(forged) + cur):
                    continue
                if pad == 1:  # 우연히 \x02\x02 등이 된 경우를 배제
                    forged[pos - 1] ^= 0xFF
                    if not oracle(bytes(forged) + cur):
                        continue
                inter[pos] = guess ^ pad
                break
        plaintext += bytes(i ^ p for i, p in zip(inter, prev))
    return pkcs7_unpad(plaintext)


# --- nonce 재사용 ------------------------------------------------------------------
def ctr_encrypt(key: bytes, nonce: bytes, pt: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()  # GCM 내부의 CTR와 같다
    return enc.update(pt) + enc.finalize()


def recover_with_known_plaintext(ct_known: bytes, pt_known: bytes, ct_target: bytes) -> bytes:
    """같은 (키, nonce)면 키스트림이 같다: P2 = C2 ⊕ C1 ⊕ P1."""
    return bytes(a ^ b ^ c for a, b, c in zip(ct_target, ct_known, pt_known))


# --- JWT 알고리즘 혼동 -------------------------------------------------------------
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def jwt_sign_rs256(priv: rsa.RSAPrivateKey, claims: dict) -> str:
    head = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = priv.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{_b64(sig)}"


def pem(pub: rsa.RSAPublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def jwt_verify_naive(token: str, key_pem: bytes) -> dict:
    """취약: 토큰 헤더의 alg를 그대로 믿는다."""
    head, body, sig = token.split(".")
    alg = json.loads(_unb64(head))["alg"]
    signed = f"{head}.{body}".encode()
    if alg == "none":
        pass
    elif alg == "HS256":  # 같은 '키' 바이트를 HMAC 비밀로 사용
        if not hmac.compare_digest(hmac.new(key_pem, signed, hashlib.sha256).digest(), _unb64(sig)):
            raise ValueError("bad signature")
    elif alg == "RS256":
        try:
            serialization.load_pem_public_key(key_pem).verify(_unb64(sig), signed, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise ValueError("bad signature")
    else:
        raise ValueError("unknown alg")
    return json.loads(_unb64(body))


def jwt_verify_pinned(token: str, pub: rsa.RSAPublicKey) -> dict:
    """안전: 서버가 기대하는 알고리즘과 키 타입을 고정한다."""
    head, body, sig = token.split(".")
    if json.loads(_unb64(head)).get("alg") != "RS256":
        raise ValueError("unexpected alg")
    try:
        pub.verify(_unb64(sig), f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise ValueError("bad signature")
    return json.loads(_unb64(body))


def forge_alg_none(claims: dict) -> str:
    return f"{_b64(json.dumps({'alg': 'none'}).encode())}.{_b64(json.dumps(claims).encode())}."


def forge_hs256_with_public_key(public_pem: bytes, claims: dict) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps(claims).encode())
    sig = hmac.new(public_pem, f"{head}.{body}".encode(), hashlib.sha256).digest()  # 공개키는 누구나 안다
    return f"{head}.{body}.{_b64(sig)}"


# --- 소수 공유 RSA (Heninger 외 2012, "Mining your Ps and Qs") ----------------------
def factor_shared_primes(moduli: list[int]) -> dict[int, tuple[int, int]]:
    """쌍마다 gcd를 계산. 실제 연구는 수백만 개 키에 batch GCD를 적용했다."""
    found = {}
    for i, n1 in enumerate(moduli):
        for n2 in moduli[i + 1:]:
            g = math.gcd(n1, n2)
            if 1 < g < n1:
                found[n1] = (g, n1 // g)
                found[n2] = (g, n2 // g)
    return found


def private_key_from_factors(p: int, q: int, e: int = 65537) -> rsa.RSAPrivateKey:
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(
        p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), rsa.RSAPublicNumbers(e, p * q)
    ).private_key()
