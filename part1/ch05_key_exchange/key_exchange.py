"""5장 키 교환 예제."""
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# RFC 3526 2048비트 MODP 그룹 (group 14). p는 안전 소수, g=2는 위수 q=(p-1)/2인 부분군을 생성.
MODP_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A0879"
    "8E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B"
    "0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA4836"
    "1C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804"
    "F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6"
    "955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
MODP_G = 2
MODP_Q = (MODP_P - 1) // 2


def hkdf(secret: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), length, salt=None, info=info).derive(secret)


# --- 유한체 Diffie-Hellman --------------------------------------------------
def ffdh_keypair() -> tuple[int, int]:
    priv = secrets.randbelow(MODP_Q - 2) + 2
    return priv, pow(MODP_G, priv, MODP_P)


def validate_ffdh_public(pub: int) -> None:
    """공개키 검증: 범위 + 부분군 소속. 생략하면 공유 비밀을 1, p-1 같은 값으로 강제당할 수 있다."""
    if not 1 < pub < MODP_P - 1 or pow(pub, MODP_Q, MODP_P) != 1:
        raise ValueError("잘못된 DH 공개키")


def ffdh_shared(priv: int, peer_pub: int, validate: bool = True) -> int:
    if validate:
        validate_ffdh_public(peer_pub)
    return pow(peer_pub, priv, MODP_P)


# --- X25519 (ECDH) + HKDF -------------------------------------------------
def raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_session_key(priv: x25519.X25519PrivateKey, peer_pub: x25519.X25519PublicKey) -> bytes:
    """원시 공유 비밀은 균일하지 않으므로 KDF로 세션 키를 만든다. 양쪽 공개키를 info에 묶는다."""
    shared = priv.exchange(peer_pub)
    a, b = sorted([raw(priv.public_key()), raw(peer_pub)])
    return hkdf(shared, b"rwc-ch05 x25519" + a + b)


# --- ECDH P-256 -----------------------------------------------------------
def p256_shared(priv: ec.EllipticCurvePrivateKey, peer_pub: ec.EllipticCurvePublicKey) -> bytes:
    return priv.exchange(ec.ECDH(), peer_pub)  # 라이브러리가 점이 곡선 위에 있는지 검증
