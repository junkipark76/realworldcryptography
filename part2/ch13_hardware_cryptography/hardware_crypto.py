"""13장 하드웨어 암호 예제 (시뮬레이션).

실제 HSM/TPM/스마트카드 없이 그 동작 원리와 대표 공격을 재현한다:
- 키 추출 불가 HSM과 PIN 시도 제한
- TPM PCR 확장(측정 부팅)과 봉인(sealing)
- 비교 연산 타이밍 부채널 (연산 횟수로 시간 모사)
- RSA-CRT 결함 주입(Bellcore) 공격
"""
import hashlib
import hmac
import math
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --- HSM / 보안 요소 ------------------------------------------------------------
class LockedError(Exception):
    pass


class SimulatedHSM:
    """키는 내부에서 생성되고 핸들로만 참조된다. 밖으로 내보내는 API가 없다."""

    def __init__(self, pin: str, max_tries: int = 3):
        self._pin_hash = hashlib.sha256(pin.encode()).digest()
        self._keys: dict[int, ec.EllipticCurvePrivateKey] = {}
        self.tries_left, self._max, self._session = max_tries, max_tries, False

    def login(self, pin: str) -> bool:
        if self.tries_left == 0:
            raise LockedError("PIN 잠김")
        if hmac.compare_digest(hashlib.sha256(pin.encode()).digest(), self._pin_hash):
            self.tries_left, self._session = self._max, True
            return True
        self.tries_left -= 1  # 무차별 대입을 하드웨어가 직접 막는다
        return False

    def generate_key(self) -> int:
        self._require_login()
        handle = len(self._keys) + 1
        self._keys[handle] = ec.generate_private_key(ec.SECP256R1())
        return handle

    def public_key(self, handle: int):
        return self._keys[handle].public_key()

    def sign(self, handle: int, msg: bytes) -> bytes:
        self._require_login()
        return self._keys[handle].sign(msg, ec.ECDSA(hashes.SHA256()))

    def _require_login(self):
        if not self._session:
            raise PermissionError("로그인 필요")


# --- TPM: PCR 확장과 봉인 ---------------------------------------------------------
class SimulatedTPM:
    def __init__(self):
        self.pcr = b"\x00" * 32
        self._srk = secrets.token_bytes(32)  # 저장소 루트 키: 칩 밖으로 나가지 않음

    def extend(self, measurement: bytes):
        """PCR은 덮어쓸 수 없고 확장만 가능: PCR = H(PCR || H(m)). 순서까지 반영된다."""
        self.pcr = hashlib.sha256(self.pcr + hashlib.sha256(measurement).digest()).digest()

    def reset(self):  # 재부팅
        self.pcr = b"\x00" * 32

    def seal(self, secret: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._srk).encrypt(nonce, secret, self.pcr)  # PCR 값을 AAD로 묶음

    def unseal(self, blob: bytes) -> bytes:
        return AESGCM(self._srk).decrypt(blob[:12], blob[12:], self.pcr)  # 다른 부팅 상태면 InvalidTag


def boot(tpm: SimulatedTPM, stages: list[bytes]):
    tpm.reset()
    for s in stages:
        tpm.extend(s)


# --- 타이밍 부채널 ----------------------------------------------------------------
class TimingOracle:
    """MAC 검증 서버. 비교에 걸린 '시간'(비교한 바이트 수)을 함께 돌려준다."""

    def __init__(self, key: bytes, constant_time: bool):
        self.key, self.ct = key, constant_time

    def verify(self, msg: bytes, tag: bytes) -> tuple[bool, int]:
        expected = hmac.new(self.key, msg, hashlib.sha256).digest()
        if self.ct:
            diff = 0
            for x, y in zip(expected, tag):
                diff |= x ^ y
            return diff == 0 and len(tag) == len(expected), len(expected)
        for i, (x, y) in enumerate(zip(expected, tag)):  # 첫 불일치에서 바로 반환
            if x != y:
                return False, i + 1
        return len(tag) == len(expected), len(expected)


def timing_attack(oracle: TimingOracle, msg: bytes, tag_len: int = 32) -> bytes | None:
    """바이트별로 가장 오래 걸린 후보를 고른다: 2^256 대신 256*32번 시도."""
    known = b""
    for pos in range(tag_len):
        best, best_t = 0, -1
        for b in range(256):
            guess = known + bytes([b]) + b"\x00" * (tag_len - pos - 1)
            ok, t = oracle.verify(msg, guess)
            if ok:
                return guess
            if t > best_t:
                best, best_t = b, t
        known += bytes([best])
    return known if oracle.verify(msg, known)[0] else None


# --- RSA-CRT 결함 주입 공격 (Boneh-DeMillo-Lipton, 1997) ----------------------------
def rsa_crt_sign(key: rsa.RSAPrivateKey, m: int, fault: bool = False) -> int:
    """CRT로 서명하면 4배 빠르지만, 한쪽 계산에 결함이 생기면 키가 드러난다."""
    n = key.private_numbers()
    sp = pow(m, n.dmp1, n.p)
    sq = pow(m, n.dmq1, n.q)
    if fault:
        sq ^= 1  # 전압 글리치/레이저로 비트 하나가 뒤집혔다고 가정
    h_ = n.iqmp * (sp - sq) % n.p
    return sq + h_ * n.q


def fault_attack(pub: rsa.RSAPublicKey, m: int, faulty_sig: int) -> int:
    """s^e ≡ m (mod p)는 성립하고 (mod q)는 깨지므로 gcd(s^e - m, N) = p."""
    nums = pub.public_numbers()
    return math.gcd((pow(faulty_sig, nums.e, nums.n) - m) % nums.n, nums.n)


def rsa_crt_sign_checked(key: rsa.RSAPrivateKey, m: int, fault: bool = False) -> int:
    """대응책: 내보내기 전에 서명을 검증한다."""
    s = rsa_crt_sign(key, m, fault)
    pub = key.public_key().public_numbers()
    if pow(s, pub.e, pub.n) != m:
        raise RuntimeError("결함 탐지: 서명을 내보내지 않음")
    return s
