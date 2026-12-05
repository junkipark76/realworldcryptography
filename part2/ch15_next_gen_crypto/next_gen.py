"""15장 차세대 암호 예제.

- 다자간 계산(MPC): 가법 비밀 분산, Beaver 삼중항 곱셈, DH 기반 사적 집합 교집합(PSI)
- 동형 암호: Paillier(덧셈 동형), 정수 위 장난감 FHE(DGHV)와 잡음 증가
- 영지식 증명(zk-SNARK의 앞단): 회로 -> R1CS -> QAP, 무작위 점 검사
"""
import hashlib
import math
import secrets

from cryptography.hazmat.primitives.asymmetric import rsa

from key_exchange import MODP_P, MODP_Q  # 5장의 MODP 그룹

FIELD = 2**61 - 1  # 메르센 소수: MPC와 QAP의 유한체


# --- MPC: 가법 비밀 분산 ----------------------------------------------------------
def share(x: int, n: int) -> list[int]:
    parts = [secrets.randbelow(FIELD) for _ in range(n - 1)]
    return parts + [(x - sum(parts)) % FIELD]


def reconstruct(parts: list[int]) -> int:
    return sum(parts) % FIELD


def private_sum(inputs: list[int]) -> int:
    """각자 입력을 n조각으로 나눠 나눠준다. 참가자 i는 받은 조각의 합만 공개한다."""
    n = len(inputs)
    dealt = [share(x, n) for x in inputs]  # dealt[j][i]: j의 입력 중 i가 받은 조각
    partial = [sum(dealt[j][i] for j in range(n)) % FIELD for i in range(n)]
    return reconstruct(partial)


def beaver_triple(n: int):
    """신뢰된 딜러(또는 오프라인 단계)가 c = a*b인 무작위 삼중항의 조각을 나눠준다."""
    a, b = secrets.randbelow(FIELD), secrets.randbelow(FIELD)
    return share(a, n), share(b, n), share(a * b % FIELD, n)


def mpc_multiply(x_sh: list[int], y_sh: list[int]) -> list[int]:
    """x, y를 모르는 채로 x*y의 조각을 계산. 공개되는 d=x-a, e=y-b는 일회용 마스크로 가려진다."""
    n = len(x_sh)
    a, b, c = beaver_triple(n)
    d = reconstruct([(x - ai) % FIELD for x, ai in zip(x_sh, a)])
    e = reconstruct([(y - bi) % FIELD for y, bi in zip(y_sh, b)])
    out = [(ci + d * bi + e * ai) % FIELD for ai, bi, ci in zip(a, b, c)]
    out[0] = (out[0] + d * e) % FIELD  # 상수항은 한 명만 더한다
    return out


# --- PSI: H(x)^(ab) 비교 ----------------------------------------------------------
def _hash_to_group(item: str) -> int:
    h = int.from_bytes(hashlib.shake_256(item.encode()).digest(272), "big") % MODP_P
    return pow(h, 2, MODP_P)


def psi(alice_set: set[str], bob_set: set[str]) -> set[str]:
    """지수 연산이 교환 가능하므로 (H^a)^b = (H^b)^a. 교집합 외 원소는 서로 알 수 없다."""
    a, b = secrets.randbelow(MODP_Q - 2) + 2, secrets.randbelow(MODP_Q - 2) + 2
    alice_list = sorted(alice_set)
    a_blinded = [pow(_hash_to_group(x), a, MODP_P) for x in alice_list]  # Alice -> Bob
    a_double = [pow(v, b, MODP_P) for v in a_blinded]  # Bob -> Alice (순서 유지)
    b_double = {pow(pow(_hash_to_group(y), b, MODP_P), a, MODP_P) for y in bob_set}  # Bob이 H^b를 보내면 Alice가 ^a
    return {x for x, v in zip(alice_list, a_double) if v in b_double}


# --- Paillier 덧셈 동형 암호 -----------------------------------------------------
class Paillier:
    def __init__(self, bits: int = 1024):
        k = rsa.generate_private_key(65537, bits).private_numbers()  # 큰 소수 p, q 생성에만 사용
        p, q = k.p, k.q
        self.n, self.n2 = p * q, (p * q) ** 2
        self.lam = math.lcm(p - 1, q - 1)
        self.mu = pow(self.lam, -1, self.n)  # g = n+1일 때 L(g^λ mod n²) = λ

    def encrypt(self, m: int) -> int:
        r = secrets.randbelow(self.n - 1) + 1
        return pow(self.n + 1, m, self.n2) * pow(r, self.n, self.n2) % self.n2

    def decrypt(self, c: int) -> int:
        L = (pow(c, self.lam, self.n2) - 1) // self.n
        return L * self.mu % self.n

    def add(self, c1: int, c2: int) -> int:
        return c1 * c2 % self.n2  # 암호문 곱 = 평문 합

    def mul_const(self, c: int, k: int) -> int:
        return pow(c, k, self.n2)


# --- 장난감 FHE (DGHV: van Dijk-Gentry-Halevi-Vaikuntanathan, 대칭키 버전) ----------
class ToyFHE:
    """c = p*q + 2r + m. 덧셈은 XOR, 곱셈은 AND. 잡음 2r+m이 p/2를 넘으면 복호화가 깨진다."""

    def __init__(self, p_bits: int = 256, noise_bits: int = 16):
        self.p = secrets.randbits(p_bits) | (1 << (p_bits - 1)) | 1  # 홀수 비밀키
        self.noise_bits = noise_bits

    def encrypt(self, bit: int) -> int:
        q = secrets.randbits(self.p.bit_length() * 4)
        r = secrets.randbits(self.noise_bits)
        return self.p * q + 2 * r + bit

    def noise(self, c: int) -> int:
        x = c % self.p
        return x if x < self.p // 2 else x - self.p

    def decrypt(self, c: int) -> int:
        return self.noise(c) % 2

    def noise_budget_bits(self, c: int) -> int:
        """남은 잡음 여유(비트). 0 이하면 복호화 불가 -> 부트스트래핑이 필요한 이유."""
        return (self.p.bit_length() - 1) - abs(self.noise(c)).bit_length()


# --- 영지식 증명의 산술화: R1CS -> QAP -------------------------------------------
# 예: "x^3 + x + 5 = 35를 만족하는 x를 안다" (x = 3).
# 변수 벡터 w = [1, x, out, t1, y, t2], 게이트: t1=x*x, y=t1*x, t2=y+x, out=t2+5
R1CS_A = [[0, 1, 0, 0, 0, 0], [0, 0, 0, 1, 0, 0], [0, 1, 0, 0, 1, 0], [5, 0, 0, 0, 0, 1]]
R1CS_B = [[0, 1, 0, 0, 0, 0], [0, 1, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0]]
R1CS_C = [[0, 0, 0, 1, 0, 0], [0, 0, 0, 0, 1, 0], [0, 0, 0, 0, 0, 1], [0, 0, 1, 0, 0, 0]]


def witness(x: int) -> list[int]:
    t1 = x * x
    y = t1 * x
    t2 = y + x
    return [1, x, t2 + 5, t1, y, t2]


def _dot(u, v):
    return sum(a * b for a, b in zip(u, v)) % FIELD


def r1cs_satisfied(w: list[int]) -> bool:
    return all(_dot(a, w) * _dot(b, w) % FIELD == _dot(c, w) for a, b, c in zip(R1CS_A, R1CS_B, R1CS_C))


def _pmul(p, q):
    out = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            out[i + j] = (out[i + j] + a * b) % FIELD
    return out


def _padd(p, q):
    n = max(len(p), len(q))
    return [((p[i] if i < len(p) else 0) + (q[i] if i < len(q) else 0)) % FIELD for i in range(n)]


def _peval(p, x):
    return sum(c * pow(x, i, FIELD) for i, c in enumerate(p)) % FIELD


def _interpolate(ys: list[int]) -> list[int]:
    """점 1..k에서 ys 값을 갖는 라그랑주 다항식 (계수, 낮은 차수부터)."""
    xs = range(1, len(ys) + 1)
    out = [0]
    for i, (xi, yi) in enumerate(zip(xs, ys)):
        num, den = [1], 1
        for j, xj in enumerate(xs):
            if j != i:
                num = _pmul(num, [-xj % FIELD, 1])
                den = den * (xi - xj) % FIELD
        out = _padd(out, [c * yi * pow(den, -1, FIELD) % FIELD for c in num])
    return out


def qap_polys(w: list[int]):
    """각 행렬 열을 다항식으로 보간한 뒤 w로 선형 결합: A(t), B(t), C(t)."""
    def combine(M):
        cols = [_interpolate([row[k] for row in M]) for k in range(len(w))]
        acc = [0]
        for wk, col in zip(w, cols):
            acc = _padd(acc, [c * wk % FIELD for c in col])
        return acc

    A, B, C = combine(R1CS_A), combine(R1CS_B), combine(R1CS_C)
    Z = [1]
    for k in range(1, len(R1CS_A) + 1):
        Z = _pmul(Z, [-k % FIELD, 1])
    return A, B, C, Z


def _pdivmod(num, den):
    num = num[:]
    q = [0] * max(len(num) - len(den) + 1, 1)
    inv = pow(den[-1], -1, FIELD)
    for i in range(len(num) - len(den), -1, -1):
        coef = num[i + len(den) - 1] * inv % FIELD
        q[i] = coef
        for j, d in enumerate(den):
            num[i + j] = (num[i + j] - coef * d) % FIELD
    return q, num[: len(den) - 1]


def qap_prove(w: list[int]):
    """증명자: P = A*B - C가 Z로 나누어떨어짐을 보이는 몫 H를 계산."""
    A, B, C, Z = qap_polys(w)
    P = _padd(_pmul(A, B), [-c % FIELD for c in C])
    H, rem = _pdivmod(P, Z)
    return (A, B, C, H, Z), all(r == 0 for r in rem)


def qap_check_at_random_point(polys) -> bool:
    """검증자: 무작위 점 s 하나에서 A(s)B(s) - C(s) = H(s)Z(s)인지 확인 (슈워츠-지펠).

    실제 SNARK는 s를 아무도 모르게 숨긴 채(페어링 위 지수에서) 이 등식을 검사한다.
    """
    A, B, C, H, Z = polys
    s = secrets.randbelow(FIELD)
    return (_peval(A, s) * _peval(B, s) - _peval(C, s)) % FIELD == _peval(H, s) * _peval(Z, s) % FIELD
