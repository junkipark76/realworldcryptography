"""14장 포스트 양자 암호 예제.

- 쇼어 알고리즘의 고전적 뼈대: 위수(주기)만 찾으면 인수분해가 된다
- 해시 기반 서명: Lamport, WOTS(체크섬의 역할), Merkle 서명(상태 유지형, XMSS의 원형)
- 격자 기반: Regev LWE 장난감 암호와, 오차가 없으면 깨진다는 시연
- 표준: ML-KEM(FIPS 203), ML-DSA(FIPS 204) - cryptography 라이브러리
"""
import hashlib
import math
import secrets


# --- 쇼어 알고리즘: 양자 컴퓨터가 빠르게 하는 부분은 위수 찾기뿐 ---------------
def find_order(a: int, n: int) -> int:
    """a^r ≡ 1 (mod n)인 최소 r. 고전적으로는 지수 시간, 양자 푸리에 변환으로는 다항 시간."""
    r, x = 1, a % n
    while x != 1:
        x = x * a % n
        r += 1
    return r


def shor_classical(n: int) -> tuple[int, int]:
    for a in range(2, n):
        g = math.gcd(a, n)
        if g > 1:
            return g, n // g  # 운 좋게 공약수 발견
        r = find_order(a, n)
        if r % 2 == 0 and pow(a, r // 2, n) != n - 1:
            p = math.gcd(pow(a, r // 2, n) - 1, n)
            return p, n // p
    raise ValueError("인수분해 실패")


# --- Lamport 일회용 서명 -----------------------------------------------------------
def H(x: bytes) -> bytes:
    return hashlib.sha256(x).digest()


def _bits(msg: bytes) -> list[int]:
    d = int.from_bytes(H(msg), "big")
    return [(d >> (255 - i)) & 1 for i in range(256)]


def lamport_keygen():
    sk = [[secrets.token_bytes(32) for _ in range(2)] for _ in range(256)]
    pk = [[H(x) for x in pair] for pair in sk]
    return sk, pk


def lamport_sign(sk, msg: bytes) -> list[bytes]:
    return [sk[i][b] for i, b in enumerate(_bits(msg))]  # 비밀값의 절반을 공개


def lamport_verify(pk, msg: bytes, sig: list[bytes]) -> bool:
    return all(H(s) == pk[i][b] for i, (s, b) in enumerate(zip(sig, _bits(msg))))


def lamport_forge_after_reuse(sigs: list[tuple[bytes, list[bytes]]], target: bytes) -> list[bytes] | None:
    """같은 키로 여러 번 서명하면 공개된 비밀값을 조합해 다른 메시지 서명을 만들 수 있다."""
    leaked = {}
    for msg, sig in sigs:
        for i, (b, s) in enumerate(zip(_bits(msg), sig)):
            leaked[(i, b)] = s
    try:
        return [leaked[(i, b)] for i, b in enumerate(_bits(target))]
    except KeyError:
        return None


# --- Winternitz OTS (w = 16) -------------------------------------------------------
W, LEN1, LEN2 = 16, 64, 3  # 256비트 다이제스트 = 4비트 숫자 64개, 체크섬 3자리 (최대 960)


def _chain(x: bytes, steps: int, start: int = 0) -> bytes:
    for i in range(start, start + steps):
        x = H(bytes([i]) + x)
    return x


def wots_digits(digest_digits: list[int], checksum: bool = True) -> list[int]:
    if not checksum:
        return digest_digits
    c = sum(W - 1 - d for d in digest_digits)
    return digest_digits + [(c >> (4 * i)) & 0xF for i in reversed(range(LEN2))]


def msg_digits(msg: bytes) -> list[int]:
    d = H(msg)
    return [n for b in d for n in (b >> 4, b & 0xF)]


def wots_keygen(seed: bytes | None = None):
    seed = seed or secrets.token_bytes(32)
    sk = [H(seed + i.to_bytes(2, "big")) for i in range(LEN1 + LEN2)]
    pk = [_chain(x, W - 1) for x in sk]
    return sk, pk


def wots_sign_digits(sk, digits: list[int]) -> list[bytes]:
    return [_chain(x, d) for x, d in zip(sk, digits)]


def wots_verify_digits(pk, digits: list[int], sig: list[bytes]) -> bool:
    return len(sig) == len(digits) and all(
        _chain(s, W - 1 - d, d) == p for s, d, p in zip(sig, digits, pk)
    )


def wots_raise(sig: list[bytes], digits: list[int], new_digits: list[int]) -> list[bytes]:
    """해시 체인을 더 진행하는 것은 누구나 가능 -> 숫자를 '올리는' 위조. 체크섬이 이를 막는다."""
    return [_chain(s, nd - d, d) for s, d, nd in zip(sig, digits, new_digits)]


def wots_pk_hash(pk) -> bytes:
    return H(b"".join(pk))


# --- Merkle 서명 기법 (상태 유지형, XMSS의 원형) ----------------------------------
class MerkleSigner:
    """2^height개의 WOTS 키를 머클 트리로 묶어 공개키를 32바이트 루트 하나로 만든다."""

    def __init__(self, height: int = 3):
        self.seed = secrets.token_bytes(32)
        self.keys = [wots_keygen(H(self.seed + i.to_bytes(4, "big"))) for i in range(2**height)]
        self.levels = [[wots_pk_hash(pk) for _, pk in self.keys]]
        while len(self.levels[-1]) > 1:
            lv = self.levels[-1]
            self.levels.append([H(lv[i] + lv[i + 1]) for i in range(0, len(lv), 2)])
        self.root = self.levels[-1][0]
        self.next_index = 0  # 상태: 같은 인덱스를 다시 쓰면 안 된다

    def sign(self, msg: bytes) -> dict:
        idx = self.next_index
        if idx >= len(self.keys):
            raise RuntimeError("일회용 키 소진")
        self.next_index += 1
        sk, pk = self.keys[idx]
        path, i = [], idx
        for lv in self.levels[:-1]:
            path.append(lv[i ^ 1])
            i //= 2
        return {"idx": idx, "wots": wots_sign_digits(sk, wots_digits(msg_digits(msg))), "pk": pk, "path": path}


def merkle_sig_verify(root: bytes, msg: bytes, sig: dict) -> bool:
    if not wots_verify_digits(sig["pk"], wots_digits(msg_digits(msg)), sig["wots"]):
        return False
    acc, i = wots_pk_hash(sig["pk"]), sig["idx"]
    for sib in sig["path"]:
        acc = H(acc + sib) if i % 2 == 0 else H(sib + acc)
        i //= 2
    return acc == root


# --- Regev LWE 암호 (장난감 매개변수) --------------------------------------------
LWE_Q, LWE_N, LWE_M = 7681, 32, 96


def lwe_keygen(noise: bool = True):
    s = [secrets.randbelow(LWE_Q) for _ in range(LWE_N)]
    A = [[secrets.randbelow(LWE_Q) for _ in range(LWE_N)] for _ in range(LWE_M)]
    e = [(secrets.randbelow(3) - 1) if noise else 0 for _ in range(LWE_M)]  # 오차 ∈ {-1, 0, 1}
    b = [(sum(a * x for a, x in zip(row, s)) + ei) % LWE_Q for row, ei in zip(A, e)]
    return s, (A, b)


def lwe_encrypt(pk, bit: int) -> tuple[list[int], int]:
    A, b = pk
    r = [secrets.randbelow(2) for _ in range(LWE_M)]  # 공개 표본의 무작위 부분합
    u = [sum(r[i] * A[i][j] for i in range(LWE_M)) % LWE_Q for j in range(LWE_N)]
    v = (sum(ri * bi for ri, bi in zip(r, b)) + bit * (LWE_Q // 2)) % LWE_Q
    return u, v


def lwe_decrypt(s, ct) -> int:
    u, v = ct
    d = (v - sum(a * x for a, x in zip(u, s))) % LWE_Q  # = 작은 오차 + bit*q/2
    return int(LWE_Q // 4 < d < 3 * LWE_Q // 4)


def solve_mod_q(A: list[list[int]], b: list[int], q: int = LWE_Q) -> list[int]:
    """가우스 소거법. 오차가 없으면 LWE는 그냥 연립 일차방정식이다."""
    n = len(A[0])
    rows = [row[:] + [bi] for row, bi in zip(A, b)]
    r = 0
    for c in range(n):
        piv = next(i for i in range(r, len(rows)) if rows[i][c] % q)
        rows[r], rows[piv] = rows[piv], rows[r]
        inv = pow(rows[r][c], -1, q)
        rows[r] = [x * inv % q for x in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c]:
                f = rows[i][c]
                rows[i] = [(x - f * y) % q for x, y in zip(rows[i], rows[r])]
        r += 1
    return [rows[i][n] for i in range(n)]


# --- 표준 알고리즘 (라이브러리) ---------------------------------------------------
def mlkem_roundtrip():
    from cryptography.hazmat.primitives.asymmetric import mlkem

    sk = mlkem.MLKEM768PrivateKey.generate()
    shared_a, ct = sk.public_key().encapsulate()
    return shared_a, sk.decapsulate(ct), ct


def mldsa_sign_verify(msg: bytes):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    sk = mldsa.MLDSA65PrivateKey.generate()
    sig = sk.sign(msg)
    return sk.public_key(), sig
