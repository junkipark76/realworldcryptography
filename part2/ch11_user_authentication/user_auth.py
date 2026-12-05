"""11장 사용자 인증 예제: HOTP/TOTP, 오프라인 사전 공격, SPAKE2(PAKE), WebAuthn 방식 인증기."""
import hashlib
import hmac
import secrets
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from key_exchange import MODP_G as G, MODP_P as P, MODP_Q as Q  # 5장의 2048비트 MODP 그룹


# --- 일회용 비밀번호: HOTP(RFC 4226) / TOTP(RFC 6238) ------------------------
def hotp(key: bytes, counter: int, digits: int = 6, digest=hashlib.sha1) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    off = mac[-1] & 0x0F  # 동적 절단(dynamic truncation)
    code = int.from_bytes(mac[off:off + 4], "big") & 0x7FFFFFFF
    return str(code % 10**digits).zfill(digits)


def totp(key: bytes, unix_time: int, step: int = 30, digits: int = 6, digest=hashlib.sha1) -> str:
    return hotp(key, unix_time // step, digits, digest)


def totp_verify(key: bytes, code: str, unix_time: int, window: int = 1) -> bool:
    """시계 오차를 감안해 앞뒤 window 스텝까지 허용한다."""
    return any(
        hmac.compare_digest(totp(key, unix_time + d * 30), code) for d in range(-window, window + 1)
    )


# --- 단순 챌린지-응답의 약점: 오프라인 사전 공격 -----------------------------
def naive_challenge_response(password: str, challenge: bytes) -> bytes:
    return hmac.new(password.encode(), challenge, hashlib.sha256).digest()


def offline_dictionary_attack(challenge: bytes, response: bytes, wordlist: list[str]) -> str | None:
    """도청한 (챌린지, 응답) 한 쌍만으로 비밀번호를 무제한 추측할 수 있다."""
    for w in wordlist:
        if hmac.compare_digest(naive_challenge_response(w, challenge), response):
            return w
    return None


# --- SPAKE2 (RFC 9382 구조를 MODP 그룹 위에서) -------------------------------
def hash_to_group(label: bytes) -> int:
    """해시를 제곱해 위수 q 부분군 원소를 만든다. 이산 로그를 아무도 모르는 M, N이 필요하다."""
    h = int.from_bytes(hashlib.shake_256(b"rwc-ch11 " + label).digest(256 + 16), "big") % P
    return pow(h, 2, P)


M, N = hash_to_group(b"M"), hash_to_group(b"N")


def password_scalar(password: str, salt: bytes = b"rwc-ch11") -> int:
    # 실제로는 scrypt/argon2 같은 메모리 하드 함수로 w를 유도한다
    w = hashlib.scrypt(password.encode(), salt=salt, n=2**10, r=8, p=1, dklen=64)
    return int.from_bytes(w, "big") % Q


class Spake2:
    def __init__(self, role: str, password: str, idA: bytes = b"alice", idB: bytes = b"server"):
        assert role in ("A", "B")
        self.role, self.idA, self.idB = role, idA, idB
        self.w = password_scalar(password)
        self.x = secrets.randbelow(Q - 1) + 1
        blind = M if role == "A" else N
        self.msg = pow(G, self.x, P) * pow(blind, self.w, P) % P  # 비밀번호로 가린 DH 공개값

    def finish(self, peer_msg: int) -> bytes:
        if not 1 < peer_msg < P - 1 or pow(peer_msg, Q, P) != 1:
            raise ValueError("잘못된 SPAKE2 메시지")
        unblind = N if self.role == "A" else M
        K = pow(peer_msg * pow(unblind, -self.w, P) % P, self.x, P)
        T, S = (self.msg, peer_msg) if self.role == "A" else (peer_msg, self.msg)
        tt = b"".join(
            len(x).to_bytes(8, "little") + x
            for x in (self.idA, self.idB, _b(T), _b(S), _b(K), _b(self.w))
        )
        self.key = hashlib.sha256(tt).digest()
        return self.key

    def confirmation(self) -> bytes:
        """키 확인 MAC. 상대가 같은 비밀번호를 썼는지 세션 사용 전에 확인한다."""
        return hmac.new(self.key, b"confirm" + self.role.encode(), hashlib.sha256).digest()

    def verify_confirmation(self, tag: bytes) -> bool:
        peer = b"B" if self.role == "A" else b"A"
        return hmac.compare_digest(hmac.new(self.key, b"confirm" + peer, hashlib.sha256).digest(), tag)


def _b(x: int) -> bytes:
    return x.to_bytes(256, "big")


# --- WebAuthn 방식 인증기 (시뮬레이션) ----------------------------------------
class Authenticator:
    """보안 키 모사: 사이트(rp_id)마다 별도 키쌍, 서명 카운터, 개인키는 밖으로 나가지 않음."""

    def __init__(self):
        self._keys: dict[str, ec.EllipticCurvePrivateKey] = {}
        self.counter = 0

    def register(self, rp_id: str) -> ec.EllipticCurvePublicKey:
        self._keys[rp_id] = ec.generate_private_key(ec.SECP256R1())
        return self._keys[rp_id].public_key()

    def sign_in(self, origin: str, challenge: bytes) -> dict:
        # 브라우저가 실제 접속한 origin을 채워 넣는다. 피싱 사이트에선 다른 키가 선택되거나 없다.
        rp_id = origin.removeprefix("https://")
        key = self._keys.get(rp_id) or next(iter(self._keys.values()))  # 공격 시나리오 단순화
        self.counter += 1
        data = hashlib.sha256(origin.encode()).digest() + self.counter.to_bytes(4, "big") + challenge
        return {"data": data, "sig": key.sign(data, ec.ECDSA(hashes.SHA256())), "counter": self.counter}


class RelyingParty:
    def __init__(self, origin: str):
        self.origin, self.pub, self.last_counter = origin, None, 0

    def challenge(self) -> bytes:
        self._chal = secrets.token_bytes(32)
        return self._chal

    def verify(self, assertion: dict) -> bool:
        data = assertion["data"]
        if data[:32] != hashlib.sha256(self.origin.encode()).digest():
            return False  # 다른 origin을 위해 만든 서명 (피싱 중계)
        if data[36:] != self._chal:
            return False  # 재생 공격
        counter = int.from_bytes(data[32:36], "big")
        if counter <= self.last_counter:
            return False  # 카운터 역행: 복제된 인증기 의심
        try:
            self.pub.verify(assertion["sig"], data, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        self.last_counter = counter
        return True
