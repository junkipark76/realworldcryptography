import ssl

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519

import secure_transport as st


@pytest.fixture(scope="module")
def pki():
    ca_key, ca_cert = st.make_ca()
    key, cert = st.issue_server_cert(ca_key, ca_cert, "example.test")
    return ca_cert, key, cert


def test_tls13_handshake_and_record(pki, tmp_path):
    ca_cert, key, cert = pki
    r = st.tls_exchange(
        st.server_context(key, cert, tmp_path), st.client_context(ca_cert), "example.test", b"GET / HTTP/1.1"
    )
    assert r["version"] == "TLSv1.3"
    assert r["server_received"] == b"GET / HTTP/1.1"
    assert r["peer_cert_cn"] == "example.test"
    assert b"GET /" not in r["wire"]  # 애플리케이션 데이터는 암호화되어 전송


def test_tls_rejects_wrong_hostname(pki, tmp_path):
    ca_cert, key, cert = pki
    with pytest.raises(ssl.SSLCertVerificationError):
        st.tls_exchange(st.server_context(key, cert, tmp_path), st.client_context(ca_cert), "evil.test", b"x")


def test_tls_rejects_untrusted_ca(pki, tmp_path):
    _, key, cert = pki
    _, other_ca = st.make_ca("Other CA")  # 공격자가 만든 CA를 클라이언트는 신뢰하지 않는다
    with pytest.raises(ssl.SSLCertVerificationError):
        st.tls_exchange(st.server_context(key, cert, tmp_path), st.client_context(other_ca), "example.test", b"x")


def test_noise_xx_mutual_authentication_and_transport():
    a_s, b_s = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    alice, bob, _ = st.noise_xx_handshake(a_s, b_s)
    assert alice.handshake_hash == bob.handshake_hash
    assert alice.remote_static() == st._raw(b_s.public_key())
    assert bob.remote_static() == st._raw(a_s.public_key())
    assert bob.recv(alice.send(b"hello")) == b"hello"
    assert alice.recv(bob.send(b"world")) == b"world"


def test_noise_static_keys_are_hidden_on_the_wire():
    a_s, b_s = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    _, _, msgs = st.noise_xx_handshake(a_s, b_s)
    wire = b"".join(msgs)
    assert st._raw(a_s.public_key()) not in wire and st._raw(b_s.public_key()) not in wire


def test_noise_tampered_handshake_fails():
    alice = st.NoiseXX(True, x25519.X25519PrivateKey.generate())
    bob = st.NoiseXX(False, x25519.X25519PrivateKey.generate())
    bob.read_message(alice.write_message())
    m2 = bytearray(bob.write_message())
    m2[40] ^= 1  # 암호화된 정적 키 1비트 변조
    with pytest.raises(InvalidTag):
        alice.read_message(bytes(m2))


def test_noise_prologue_mismatch_detected():
    # 프롤로그(예: 협상된 버전)가 다르면 다운그레이드 시도로 보고 실패한다
    alice = st.NoiseXX(True, x25519.X25519PrivateKey.generate(), b"v2")
    bob = st.NoiseXX(False, x25519.X25519PrivateKey.generate(), b"v1")
    bob.read_message(alice.write_message())
    with pytest.raises(InvalidTag):
        alice.read_message(bob.write_message())
