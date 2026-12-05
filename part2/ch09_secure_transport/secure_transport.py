"""9장 보안 전송 예제: TLS 1.3(ssl 모듈, 메모리 BIO)과 Noise XX 핸드셰이크."""
import datetime
import hashlib
import hmac
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


# --- 테스트용 PKI: 루트 CA -> 서버 인증서 -------------------------------
def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _builder(subject: str, issuer: x509.Name, pub):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
    )


def make_ca(cn: str = "RWC Test Root CA"):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        _builder(cn, _name(cn), key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def issue_server_cert(ca_key, ca_cert, hostname: str):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        _builder(hostname, ca_cert.subject, key.public_key())
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _pem(obj) -> bytes:
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM)
    return obj.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def server_context(key, cert, tmpdir) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    certfile, keyfile = tmpdir / "server.pem", tmpdir / "server.key"
    certfile.write_bytes(_pem(cert))
    keyfile.write_bytes(_pem(key))
    ctx.load_cert_chain(certfile, keyfile)
    return ctx


def client_context(trusted_ca) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # 기본값: 인증서 체인 검증 + 호스트명 검사
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=_pem(trusted_ca).decode())
    return ctx


def tls_exchange(server_ctx, client_ctx, server_hostname: str, request: bytes) -> dict:
    """소켓 없이 메모리 BIO 두 쌍으로 TLS 핸드셰이크와 레코드 교환을 수행한다.

    인증서 검증에 실패하면 ssl.SSLCertVerificationError가 발생한다.
    """
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=server_hostname)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    wire = []  # 네트워크 관찰자가 보는 바이트

    def pump():
        for src, dst in ((c_out, s_in), (s_out, c_in)):
            data = src.read()
            wire.append(data)
            dst.write(data)

    done = {"client": False, "server": False}
    for _ in range(10):
        for name, conn in (("client", client), ("server", server)):
            if not done[name]:
                try:
                    conn.do_handshake()
                    done[name] = True
                except ssl.SSLWantReadError:
                    pass
            pump()
        if all(done.values()):
            break
    client.write(request)
    pump()
    return {
        "version": client.version(),
        "cipher": client.cipher()[0],
        "server_received": server.read(),
        "peer_cert_cn": dict(x[0] for x in client.getpeercert()["subject"])["commonName"],
        "wire": b"".join(wire),
    }


# --- Noise_XX_25519_ChaChaPoly_SHA256 ---------------------------------------
# 사양: https://noiseprotocol.org/noise.html (5장 처리 규칙, 7.5 XX 패턴)
PROTOCOL_NAME = b"Noise_XX_25519_ChaChaPoly_SHA256"
XX = [["e"], ["e", "ee", "s", "es"], ["s", "se"]]


def _hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    o1 = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    o2 = hmac.new(temp, o1 + b"\x02", hashlib.sha256).digest()
    return o1, o2


def _raw(pub: x25519.X25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class CipherState:
    def __init__(self, k: bytes | None = None):
        self.k, self.n = k, 0

    def _nonce(self) -> bytes:
        return b"\x00" * 4 + self.n.to_bytes(8, "little")

    def encrypt(self, ad: bytes, pt: bytes) -> bytes:
        if self.k is None:
            return pt
        ct = ChaCha20Poly1305(self.k).encrypt(self._nonce(), pt, ad)
        self.n += 1
        return ct

    def decrypt(self, ad: bytes, ct: bytes) -> bytes:
        if self.k is None:
            return ct
        pt = ChaCha20Poly1305(self.k).decrypt(self._nonce(), ct, ad)  # 실패 시 InvalidTag
        self.n += 1
        return pt


class SymmetricState:
    def __init__(self):
        # 프로토콜 이름이 32바이트 이하이면 0으로 채워 그대로 h의 초기값으로 쓴다
        self.h = PROTOCOL_NAME.ljust(32, b"\x00")
        self.ck = self.h
        self.cs = CipherState()

    def mix_hash(self, data: bytes):
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm: bytes):
        self.ck, k = _hkdf2(self.ck, ikm)
        self.cs = CipherState(k)

    def encrypt_and_hash(self, pt: bytes) -> bytes:
        ct = self.cs.encrypt(self.h, pt)  # 전사(transcript) 해시를 AD로 묶는다
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ct: bytes) -> bytes:
        pt = self.cs.decrypt(self.h, ct)
        self.mix_hash(ct)
        return pt

    def split(self) -> tuple[CipherState, CipherState]:
        k1, k2 = _hkdf2(self.ck, b"")
        return CipherState(k1), CipherState(k2)


class NoiseXX:
    """XX: 양쪽 모두 정적 키를 암호화해 보내므로 상호 인증 + 신원 은닉."""

    def __init__(self, initiator: bool, static: x25519.X25519PrivateKey, prologue: bytes = b""):
        self.initiator, self.s = initiator, static
        self.e = self.re = self.rs = None
        self.ss = SymmetricState()
        self.ss.mix_hash(prologue)
        self.step = 0
        self.send_cs = self.recv_cs = None

    def _dh(self, token: str) -> bytes:
        a, b = token  # 첫 글자는 개시자, 둘째 글자는 응답자의 키 종류
        mine_t, theirs_t = (a, b) if self.initiator else (b, a)
        mine = self.e if mine_t == "e" else self.s
        theirs = self.re if theirs_t == "e" else self.rs
        return mine.exchange(theirs)

    def write_message(self, payload: bytes = b"") -> bytes:
        out = b""
        for tok in XX[self.step]:
            if tok == "e":
                self.e = x25519.X25519PrivateKey.generate()
                out += _raw(self.e.public_key())
                self.ss.mix_hash(_raw(self.e.public_key()))
            elif tok == "s":
                out += self.ss.encrypt_and_hash(_raw(self.s.public_key()))
            else:
                self.ss.mix_key(self._dh(tok))
        out += self.ss.encrypt_and_hash(payload)
        self._advance()
        return out

    def read_message(self, msg: bytes) -> bytes:
        for tok in XX[self.step]:
            if tok == "e":
                raw_e, msg = msg[:32], msg[32:]
                self.re = x25519.X25519PublicKey.from_public_bytes(raw_e)
                self.ss.mix_hash(raw_e)
            elif tok == "s":
                n = 48 if self.ss.cs.k is not None else 32  # 암호화되면 태그 16바이트 추가
                raw_s, msg = msg[:n], msg[n:]
                self.rs = x25519.X25519PublicKey.from_public_bytes(self.ss.decrypt_and_hash(raw_s))
            else:
                self.ss.mix_key(self._dh(tok))
        payload = self.ss.decrypt_and_hash(msg)
        self._advance()
        return payload

    def _advance(self):
        self.step += 1
        if self.step == len(XX):
            c1, c2 = self.ss.split()
            self.send_cs, self.recv_cs = (c1, c2) if self.initiator else (c2, c1)

    @property
    def handshake_hash(self) -> bytes:
        return self.ss.h

    def remote_static(self) -> bytes:
        return _raw(self.rs)

    def send(self, pt: bytes) -> bytes:
        return self.send_cs.encrypt(b"", pt)

    def recv(self, ct: bytes) -> bytes:
        return self.recv_cs.decrypt(b"", ct)


def noise_xx_handshake(alice_static, bob_static, prologue=b""):
    alice = NoiseXX(True, alice_static, prologue)
    bob = NoiseXX(False, bob_static, prologue)
    m1 = alice.write_message()
    bob.read_message(m1)
    m2 = bob.write_message(b"bob payload")
    alice.read_message(m2)
    m3 = alice.write_message(b"alice payload")
    bob.read_message(m3)
    return alice, bob, (m1, m2, m3)
