"""3장 메시지 인증 코드(MAC) 예제."""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as c_hmac

import sha256_pure


# --- HMAC-SHA256 --------------------------------------------------------
def hmac_tag(key: bytes, msg: bytes) -> bytes:
    h = c_hmac.HMAC(key, hashes.SHA256())
    h.update(msg)
    return h.finalize()


def hmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    """상수 시간 비교. `==`는 첫 불일치 바이트에서 멈춰 타이밍 정보가 샌다."""
    return hmac.compare_digest(hmac_tag(key, msg), tag)


# --- 재전송(replay) 방지: 카운터를 MAC 대상에 포함 -------------------------
class ReplayProtectedChannel:
    def __init__(self, key: bytes):
        self.key = key
        self.send_ctr = 0
        self.recv_ctr = 0

    def send(self, msg: bytes) -> tuple[int, bytes, bytes]:
        ctr = self.send_ctr
        self.send_ctr += 1
        return ctr, msg, hmac_tag(self.key, struct.pack(">Q", ctr) + msg)

    def receive(self, ctr: int, msg: bytes, tag: bytes) -> bytes:
        if ctr != self.recv_ctr:
            raise ValueError("재전송 또는 순서 오류")
        if not hmac_verify(self.key, struct.pack(">Q", ctr) + msg, tag):
            raise ValueError("MAC 검증 실패")
        self.recv_ctr += 1
        return msg


# --- 나쁜 MAC: SHA256(key || msg)와 길이 확장 공격 -------------------------
def naive_mac(key: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(key + msg).digest()


def length_extension_forge(msg: bytes, tag: bytes, key_len: int, extra: bytes):
    """키를 모른 채 msg || padding || extra 에 대한 유효한 naive_mac 태그를 만든다."""
    glue = sha256_pure.padding(key_len + len(msg))
    forged_msg = msg + glue + extra
    state = sha256_pure.digest_to_state(tag)
    forged_tag = sha256_pure.sha256(extra, state=state, prefix_len=key_len + len(forged_msg) - len(extra))
    return forged_msg, forged_tag
