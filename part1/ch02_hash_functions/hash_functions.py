"""2장 해시 함수 예제."""
import hashlib
import hmac
import os
import struct


# --- 커밋먼트: 해시로 값을 숨겼다가 나중에 공개 -------------------------
def commit(value: bytes) -> tuple[bytes, bytes]:
    """(commitment, opening)을 반환. 무작위 nonce로 추측 공격(brute force)을 막는다."""
    nonce = os.urandom(32)
    return hashlib.sha3_256(nonce + value).digest(), nonce


def verify_commitment(commitment: bytes, value: bytes, nonce: bytes) -> bool:
    return hmac.compare_digest(commitment, hashlib.sha3_256(nonce + value).digest())


# --- 여러 값을 해싱할 때의 모호성과 TupleHash 방식 -------------------------
def naive_concat_hash(*parts: bytes) -> bytes:
    """나쁜 예: 단순 연결. ('ab','c')와 ('a','bc')가 충돌한다."""
    return hashlib.sha256(b"".join(parts)).digest()


def tuple_hash(*parts: bytes) -> bytes:
    """각 항목에 길이를 앞에 붙여 모호성을 없앤다 (TupleHash의 아이디어)."""
    enc = b"".join(struct.pack(">Q", len(p)) + p for p in parts)
    return hashlib.sha256(struct.pack(">Q", len(parts)) + enc).digest()


# --- 생일 공격: 출력을 잘라 쓰면 충돌이 2^(n/2)번 만에 나온다 -------------
def truncated_hash(data: bytes, bits: int) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big") >> (256 - bits)


def find_truncated_collision(bits: int) -> tuple[bytes, bytes]:
    seen: dict[int, bytes] = {}
    i = 0
    while True:
        m = i.to_bytes(8, "big")
        h = truncated_hash(m, bits)
        if h in seen:
            return seen[h], m
        seen[h] = m
        i += 1


# --- XOF: 원하는 길이만큼 출력 ------------------------------------------
def xof(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)


# --- 패스워드 해싱: 느리고 메모리를 많이 쓰는 해시 (scrypt) ----------------
SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)


def hash_password(password: str) -> bytes:
    salt = os.urandom(16)
    return salt + hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)


def verify_password(password: str, stored: bytes) -> bool:
    salt, expected = stored[:16], stored[16:]
    actual = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return hmac.compare_digest(actual, expected)
