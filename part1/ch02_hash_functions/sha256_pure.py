"""순수 Python SHA-256 (학습용).

머클-담금질(Merkle–Damgård) 구조를 직접 보여 주기 위한 구현이다.
내부 상태를 외부에서 지정할 수 있어 3장의 길이 확장 공격에 재사용한다.
"""
import struct


def _primes(n):
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out):
            out.append(c)
        c += 1
    return out


def _iroot(x, k):
    """정수 k제곱근(내림)."""
    r = 1 << ((x.bit_length() + k - 1) // k)
    while True:
        s = ((k - 1) * r + x // r ** (k - 1)) // k
        if s >= r:
            return r
        r = s


# 상수: 소수의 제곱근/세제곱근 소수부 상위 32비트 (FIPS 180-4)
H0 = [_iroot(p << 64, 2) & 0xFFFFFFFF for p in _primes(8)]
K = [_iroot(p << 96, 3) & 0xFFFFFFFF for p in _primes(64)]
MASK = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def compress(state, block):
    """압축 함수: 32바이트 상태 + 64바이트 블록 -> 새 상태."""
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + K[i] + w[i]) & MASK
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & MASK
        a, b, c, d, e, f, g, h = (t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g
    return [(x + y) & MASK for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def padding(message_len):
    """message_len 바이트 메시지 뒤에 붙는 MD 패딩."""
    pad = b"\x80" + b"\x00" * ((55 - message_len) % 64)
    return pad + struct.pack(">Q", message_len * 8)


def sha256(data, state=None, prefix_len=0):
    """SHA-256. state/prefix_len을 주면 '이미 prefix_len 바이트를 처리한 상태'에서 이어서 해싱한다."""
    st = list(H0 if state is None else state)
    msg = data + padding(prefix_len + len(data))
    for i in range(0, len(msg), 64):
        st = compress(st, msg[i : i + 64])
    return struct.pack(">8I", *st)


def digest_to_state(digest):
    return list(struct.unpack(">8I", digest))
