import pytest

import next_gen as ng


def test_private_sum_of_salaries():
    salaries = [5200, 6100, 4800, 7300]
    assert ng.private_sum(salaries) == sum(salaries)


def test_single_share_reveals_nothing():
    # 조각 하나는 균일 분포라 원래 값과 무관하다: 같은 조각이 어떤 값의 분할로도 가능
    s = ng.share(42, 3)
    fake_last = (999 - s[0] - s[1]) % ng.FIELD
    assert ng.reconstruct([s[0], s[1], fake_last]) == 999


def test_beaver_multiplication():
    x, y = 1234, 5678
    assert ng.reconstruct(ng.mpc_multiply(ng.share(x, 3), ng.share(y, 3))) == x * y


def test_psi():
    alice = {"alice@a.com", "bob@b.com", "carol@c.com"}
    bob = {"bob@b.com", "dave@d.com", "carol@c.com"}
    assert ng.psi(alice, bob) == {"bob@b.com", "carol@c.com"}


@pytest.fixture(scope="module")
def paillier():
    return ng.Paillier(1024)


def test_paillier_homomorphic_addition(paillier):
    votes = [1, 0, 1, 1, 0, 1]
    tally = paillier.encrypt(0)
    for v in votes:
        tally = paillier.add(tally, paillier.encrypt(v))  # 개별 표를 복호화하지 않고 집계
    assert paillier.decrypt(tally) == sum(votes)
    assert paillier.decrypt(paillier.mul_const(paillier.encrypt(7), 6)) == 42


def test_paillier_is_probabilistic(paillier):
    assert paillier.encrypt(1) != paillier.encrypt(1)


def test_toy_fhe_evaluates_and_or_xor():
    fhe = ng.ToyFHE()
    for a in (0, 1):
        for b in (0, 1):
            ca, cb = fhe.encrypt(a), fhe.encrypt(b)
            assert fhe.decrypt(ca + cb) == a ^ b
            assert fhe.decrypt(ca * cb) == a & b


def test_toy_fhe_noise_grows_until_failure():
    fhe = ng.ToyFHE(p_bits=256, noise_bits=16)
    c = fhe.encrypt(1)
    true_noise = fhe.noise(c)
    budgets = []
    while abs(true_noise) < fhe.p // 2:
        assert fhe.decrypt(c) == 1 and fhe.noise(c) == true_noise
        budgets.append(fhe.noise_budget_bits(c))
        c, true_noise = c * c, true_noise * true_noise  # 곱셈마다 잡음이 제곱으로 커진다
    assert budgets == sorted(budgets, reverse=True) and len(budgets) <= 5
    # 잡음이 p/2를 넘으면 mod p에서 감겨 버려 복호 결과가 더는 보장되지 않는다 -> 부트스트래핑 필요
    assert fhe.noise(c) != true_noise


def test_r1cs_and_qap_for_valid_witness():
    w = ng.witness(3)
    assert w[2] == 35 and ng.r1cs_satisfied(w)
    polys, divisible = ng.qap_prove(w)
    assert divisible and ng.qap_check_at_random_point(polys)


def test_qap_rejects_wrong_witness():
    w = ng.witness(3)
    w[4] += 1  # 중간값 y를 속인 증명
    assert not ng.r1cs_satisfied(w)
    polys, divisible = ng.qap_prove(w)
    assert not divisible and not ng.qap_check_at_random_point(polys)
