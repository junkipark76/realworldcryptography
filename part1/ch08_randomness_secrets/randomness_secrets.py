"""8장 무작위성과 비밀 예제."""
import random
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand


# --- 난수: 암호에는 OS CSPRNG(secrets/os.urandom)를 쓴다 -------------------
def secure_token(n: int = 32) -> bytes:
    return secrets.token_bytes(n)


def insecure_token(seed: int, n: int = 32) -> bytes:
    """나쁜 예: random 모듈(메르센 트위스터)은 시드만 알면 재현된다."""
    return random.Random(seed).randbytes(n)


# --- 키 유도: HKDF로 하나의 비밀에서 여러 키를 뽑는다 -----------------------
def derive_keys(master: bytes, salt: bytes, labels: list[bytes], length: int = 32) -> dict[bytes, bytes]:
    prk = HKDF(hashes.SHA256(), 32, salt=salt, info=b"").derive(master)  # 단순화를 위해 extract 대용
    return {lab: HKDFExpand(hashes.SHA256(), length, info=lab).derive(prk) for lab in labels}


# --- 비밀 분산 -----------------------------------------------------------
def xor_split(secret: bytes, n: int) -> list[bytes]:
    """n-of-n: 모든 조각이 있어야 복원된다."""
    shares = [secrets.token_bytes(len(secret)) for _ in range(n - 1)]
    last = secret
    for s in shares:
        last = bytes(x ^ y for x, y in zip(last, s))
    return shares + [last]


def xor_combine(shares: list[bytes]) -> bytes:
    out = bytes(len(shares[0]))
    for s in shares:
        out = bytes(x ^ y for x, y in zip(out, s))
    return out


PRIME = 2**521 - 1  # 메르센 소수. 이 유한체 위에서 다항식을 다룬다.


def shamir_split(secret: int, n: int, k: int) -> list[tuple[int, int]]:
    """k-of-n 샤미르 비밀 분산: 비밀을 상수항으로 하는 k-1차 다항식의 점 n개."""
    if not 0 <= secret < PRIME or not 1 <= k <= n:
        raise ValueError
    coeffs = [secret] + [secrets.randbelow(PRIME) for _ in range(k - 1)]

    def f(x):
        return sum(c * pow(x, i, PRIME) for i, c in enumerate(coeffs)) % PRIME

    return [(x, f(x)) for x in range(1, n + 1)]


def shamir_combine(shares: list[tuple[int, int]]) -> int:
    """라그랑주 보간으로 f(0)을 구한다."""
    total = 0
    for i, (xi, yi) in enumerate(shares):
        num = den = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = num * -xj % PRIME
                den = den * (xi - xj) % PRIME
        total += yi * num * pow(den, -1, PRIME)
    return total % PRIME
