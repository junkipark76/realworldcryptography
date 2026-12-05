"""10장 종단 간 암호화 예제: 지문 비교(TOFU), Signal의 X3DH와 Double Ratchet."""
import hashlib
import hmac

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def hkdf(ikm: bytes, info: bytes, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(hashes.SHA256(), length, salt=salt, info=info).derive(ikm)


# --- 신원 키 지문 (Signal의 safety number를 단순화) -----------------------
def fingerprint(pub_a: bytes, pub_b: bytes) -> str:
    """두 사람이 같은 숫자를 보면 중간자가 키를 바꾸지 않았다는 뜻 (대역 외 비교)."""
    digest = hashlib.sha512(b"".join(sorted([pub_a, pub_b]))).digest()
    return " ".join(f"{int.from_bytes(digest[i:i + 5], 'big') % 100000:05d}" for i in range(0, 60, 5))


class TofuStore:
    """처음 본 키를 신뢰하고(Trust On First Use), 이후 키가 바뀌면 경고한다."""

    def __init__(self):
        self.known: dict[str, bytes] = {}

    def check(self, user: str, pub: bytes) -> str:
        if user not in self.known:
            self.known[user] = pub
            return "new"
        return "ok" if hmac.compare_digest(self.known[user], pub) else "changed"


# --- X3DH (Extended Triple Diffie-Hellman) ---------------------------------
# Signal은 XEdDSA로 X25519 신원 키로 서명하지만, 여기서는 서명용 Ed25519 키를 따로 둔다.
class PrekeyBundleOwner:
    def __init__(self):
        self.ik = x25519.X25519PrivateKey.generate()  # 신원 키 (DH용)
        self.ik_sig = ed25519.Ed25519PrivateKey.generate()  # 신원 키 (서명용)
        self.spk = x25519.X25519PrivateKey.generate()  # 서명된 사전 키
        self.opks = {i: x25519.X25519PrivateKey.generate() for i in range(3)}  # 일회용 사전 키

    def bundle(self) -> dict:
        """서버에 올려 두는 공개 묶음. 오프라인 상태여도 상대가 세션을 시작할 수 있다."""
        opk_id = next(iter(self.opks))
        return {
            "ik": raw(self.ik.public_key()),
            "ik_sig": raw(self.ik_sig.public_key()),
            "spk": raw(self.spk.public_key()),
            "spk_sig": self.ik_sig.sign(raw(self.spk.public_key())),
            "opk_id": opk_id,
            "opk": raw(self.opks[opk_id].public_key()),
        }


def _x3dh_kdf(dhs: list[bytes]) -> bytes:
    return hkdf(b"\xff" * 32 + b"".join(dhs), b"rwc-ch10 X3DH", salt=b"\x00" * 32)


def x3dh_initiate(alice_ik: x25519.X25519PrivateKey, bundle: dict):
    pub = x25519.X25519PublicKey.from_public_bytes
    ed25519.Ed25519PublicKey.from_public_bytes(bundle["ik_sig"]).verify(bundle["spk_sig"], bundle["spk"])
    ek = x25519.X25519PrivateKey.generate()
    dhs = [
        alice_ik.exchange(pub(bundle["spk"])),  # DH1: 상호 인증
        ek.exchange(pub(bundle["ik"])),  # DH2: 상호 인증
        ek.exchange(pub(bundle["spk"])),  # DH3: 전방 비밀성
        ek.exchange(pub(bundle["opk"])),  # DH4: 재사용 방지 (일회용)
    ]
    sk = _x3dh_kdf(dhs)
    ad = raw(alice_ik.public_key()) + bundle["ik"]
    header = {"ik": raw(alice_ik.public_key()), "ek": raw(ek.public_key()), "opk_id": bundle["opk_id"]}
    return sk, ad, header


def x3dh_respond(bob: PrekeyBundleOwner, header: dict):
    pub = x25519.X25519PublicKey.from_public_bytes
    opk = bob.opks.pop(header["opk_id"])  # 한 번 쓰면 삭제
    ika, ek = pub(header["ik"]), pub(header["ek"])
    dhs = [bob.spk.exchange(ika), bob.ik.exchange(ek), bob.spk.exchange(ek), opk.exchange(ek)]
    return _x3dh_kdf(dhs), header["ik"] + raw(bob.ik.public_key())


# --- Double Ratchet ----------------------------------------------------------
MAX_SKIP = 100


def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    out = hkdf(dh_out, b"rwc-ch10 ratchet", 64, salt=rk)
    return out[:32], out[32:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    """대칭 래칫: 체인 키를 한 방향으로만 전진시킨다 (이전 메시지 키 복원 불가)."""
    return hmac.new(ck, b"\x02", hashlib.sha256).digest(), hmac.new(ck, b"\x01", hashlib.sha256).digest()


def _enc(mk: bytes, pt: bytes, ad: bytes) -> bytes:
    key_iv = hkdf(mk, b"rwc-ch10 msg", 44)
    return AESGCM(key_iv[:32]).encrypt(key_iv[32:], pt, ad)


def _dec(mk: bytes, ct: bytes, ad: bytes) -> bytes:
    key_iv = hkdf(mk, b"rwc-ch10 msg", 44)
    return AESGCM(key_iv[:32]).decrypt(key_iv[32:], ct, ad)


class DoubleRatchet:
    def __init__(self, sk: bytes, ad: bytes, *, peer_ratchet_pub: bytes | None = None,
                 own_ratchet: x25519.X25519PrivateKey | None = None):
        self.ad = ad
        self.skipped: dict[tuple[bytes, int], bytes] = {}
        self.ns = self.nr = self.pn = 0
        self.ckr = None
        if peer_ratchet_pub is not None:  # 개시자(Alice)
            self.dhs = x25519.X25519PrivateKey.generate()
            self.dhr = peer_ratchet_pub
            self.rk, self.cks = kdf_rk(sk, self.dhs.exchange(x25519.X25519PublicKey.from_public_bytes(self.dhr)))
        else:  # 응답자(Bob): 서명된 사전 키를 첫 래칫 키로 사용
            self.dhs, self.dhr, self.rk, self.cks = own_ratchet, None, sk, None

    def encrypt(self, pt: bytes) -> tuple[dict, bytes]:
        self.cks, mk = kdf_ck(self.cks)
        header = {"dh": raw(self.dhs.public_key()), "pn": self.pn, "n": self.ns}
        self.ns += 1
        return header, _enc(mk, pt, self.ad + repr(sorted(header.items())).encode())

    def decrypt(self, header: dict, ct: bytes) -> bytes:
        ad = self.ad + repr(sorted(header.items())).encode()
        key = (header["dh"], header["n"])
        if key in self.skipped:  # 순서가 뒤바뀐 메시지
            return _dec(self.skipped.pop(key), ct, ad)
        if header["dh"] != self.dhr:
            self._skip(header["pn"])
            self._dh_ratchet(header["dh"])
        self._skip(header["n"])
        self.ckr, mk = kdf_ck(self.ckr)
        self.nr += 1
        return _dec(mk, ct, ad)

    def _skip(self, until: int):
        if self.ckr is None:
            return
        if until - self.nr > MAX_SKIP:
            raise ValueError("건너뛴 메시지가 너무 많음")
        while self.nr < until:
            self.ckr, mk = kdf_ck(self.ckr)
            self.skipped[(self.dhr, self.nr)] = mk
            self.nr += 1

    def _dh_ratchet(self, peer: bytes):
        """새 DH 공개키를 받을 때마다 루트 키를 갱신: 침해 후 복구(post-compromise security)."""
        self.pn, self.ns, self.nr = self.ns, 0, 0
        self.dhr = peer
        peer_pub = x25519.X25519PublicKey.from_public_bytes(peer)
        self.rk, self.ckr = kdf_rk(self.rk, self.dhs.exchange(peer_pub))
        self.dhs = x25519.X25519PrivateKey.generate()
        self.rk, self.cks = kdf_rk(self.rk, self.dhs.exchange(peer_pub))


def start_session():
    """Alice가 Bob의 사전 키 묶음으로 세션을 열고, 양쪽 Double Ratchet 상태를 돌려준다."""
    alice_ik = x25519.X25519PrivateKey.generate()
    bob = PrekeyBundleOwner()
    bundle = bob.bundle()
    sk_a, ad_a, header = x3dh_initiate(alice_ik, bundle)
    sk_b, ad_b = x3dh_respond(bob, header)
    assert sk_a == sk_b and ad_a == ad_b
    alice = DoubleRatchet(sk_a, ad_a, peer_ratchet_pub=bundle["spk"])
    bob_dr = DoubleRatchet(sk_b, ad_b, own_ratchet=bob.spk)
    return alice, bob_dr
