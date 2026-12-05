import itertools
import secrets

import randomness_secrets as rs


def test_secure_token_unique():
    assert rs.secure_token() != rs.secure_token()


def test_insecure_prng_is_reproducible():
    # 시드(예: 현재 시각)를 추측하면 '비밀' 토큰을 그대로 재현할 수 있다
    assert rs.insecure_token(1700000000) == rs.insecure_token(1700000000)


def test_hkdf_derives_independent_keys():
    keys = rs.derive_keys(secrets.token_bytes(32), b"salt", [b"enc", b"mac"])
    assert keys[b"enc"] != keys[b"mac"]
    m = b"m" * 32
    assert rs.derive_keys(m, b"s", [b"enc"]) == rs.derive_keys(m, b"s", [b"enc"])


def test_xor_secret_sharing():
    secret = b"launch code 0000"
    shares = rs.xor_split(secret, 3)
    assert rs.xor_combine(shares) == secret
    assert rs.xor_combine(shares[:2]) != secret


def test_shamir_any_k_shares_recover():
    secret = secrets.randbelow(rs.PRIME)
    shares = rs.shamir_split(secret, n=5, k=3)
    for subset in itertools.combinations(shares, 3):
        assert rs.shamir_combine(list(subset)) == secret
    assert rs.shamir_combine(shares[:2]) != secret  # k-1개로는 복원 불가
