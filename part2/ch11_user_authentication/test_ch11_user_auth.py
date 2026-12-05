import hashlib

import pytest

import user_auth as ua

RFC4226_KEY = b"12345678901234567890"


def test_hotp_rfc4226_vectors():
    expected = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
    assert [ua.hotp(RFC4226_KEY, i) for i in range(10)] == expected


@pytest.mark.parametrize(
    "t,code,digest,key",
    [
        (59, "94287082", hashlib.sha1, RFC4226_KEY),
        (1111111109, "07081804", hashlib.sha1, RFC4226_KEY),
        (1234567890, "89005924", hashlib.sha1, RFC4226_KEY),
        (59, "46119246", hashlib.sha256, b"12345678901234567890123456789012"),
        (20000000000, "77737706", hashlib.sha256, b"12345678901234567890123456789012"),
    ],
)
def test_totp_rfc6238_vectors(t, code, digest, key):
    assert ua.totp(key, t, digits=8, digest=digest) == code


def test_totp_window():
    key = b"k" * 20
    code = ua.totp(key, 1_000_000)
    assert ua.totp_verify(key, code, 1_000_000 + 30)
    assert not ua.totp_verify(key, code, 1_000_000 + 120)


def test_naive_challenge_response_falls_to_offline_dictionary_attack():
    chal = b"server-nonce"
    resp = ua.naive_challenge_response("sunshine", chal)
    assert ua.offline_dictionary_attack(chal, resp, ["123456", "password", "sunshine"]) == "sunshine"


def test_spake2_same_password_agrees_and_confirms():
    a, b = ua.Spake2("A", "correct horse"), ua.Spake2("B", "correct horse")
    ka, kb = a.finish(b.msg), b.finish(a.msg)
    assert ka == kb
    assert b.verify_confirmation(a.confirmation()) and a.verify_confirmation(b.confirmation())


def test_spake2_wrong_password_fails_confirmation():
    # 능동 공격자도 세션 한 번에 비밀번호 하나만 시험할 수 있다
    a, attacker = ua.Spake2("A", "correct horse"), ua.Spake2("B", "guess")
    assert a.finish(attacker.msg) != attacker.finish(a.msg)
    assert not a.verify_confirmation(attacker.confirmation())


def test_spake2_messages_hide_password():
    # 같은 비밀번호라도 매번 새 난수로 가려져 메시지가 달라진다
    assert ua.Spake2("A", "pw").msg != ua.Spake2("A", "pw").msg


def test_spake2_rejects_invalid_element():
    a = ua.Spake2("A", "pw")
    with pytest.raises(ValueError):
        a.finish(1)


@pytest.fixture
def webauthn():
    auth, rp = ua.Authenticator(), ua.RelyingParty("https://bank.example")
    rp.pub = auth.register("bank.example")
    return auth, rp


def test_webauthn_login(webauthn):
    auth, rp = webauthn
    assert rp.verify(auth.sign_in("https://bank.example", rp.challenge()))


def test_webauthn_phishing_relay_fails(webauthn):
    auth, rp = webauthn
    chal = rp.challenge()  # 피싱 사이트가 진짜 은행의 챌린지를 받아 사용자에게 중계
    assertion = auth.sign_in("https://bank-example.evil", chal)
    assert not rp.verify(assertion)


def test_webauthn_replay_and_counter(webauthn):
    auth, rp = webauthn
    a1 = auth.sign_in("https://bank.example", rp.challenge())
    assert rp.verify(a1)
    assert not rp.verify(a1)  # 챌린지 불일치 + 카운터 역행
