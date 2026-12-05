import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import hardware_crypto as hw


def test_hsm_signs_without_exposing_key():
    hsm = hw.SimulatedHSM("1234")
    with pytest.raises(PermissionError):
        hsm.generate_key()
    assert hsm.login("1234")
    handle = hsm.generate_key()
    sig = hsm.sign(handle, b"msg")
    hsm.public_key(handle).verify(sig, b"msg", ec.ECDSA(hashes.SHA256()))
    assert not hasattr(hsm, "export_key")


def test_hsm_pin_lockout():
    hsm = hw.SimulatedHSM("1234", max_tries=3)
    assert [hsm.login(p) for p in ("0000", "1111", "2222")] == [False] * 3
    with pytest.raises(hw.LockedError):
        hsm.login("1234")  # 올바른 PIN도 거부


def test_tpm_unseal_only_in_same_boot_state():
    tpm = hw.SimulatedTPM()
    good = [b"bootloader v1", b"kernel 6.1", b"initrd"]
    hw.boot(tpm, good)
    blob = tpm.seal(b"disk key")
    hw.boot(tpm, good)
    assert tpm.unseal(blob) == b"disk key"
    hw.boot(tpm, [b"bootloader v1", b"evil kernel", b"initrd"])
    with pytest.raises(InvalidTag):
        tpm.unseal(blob)


def test_pcr_depends_on_order():
    a, b = hw.SimulatedTPM(), hw.SimulatedTPM()
    hw.boot(a, [b"x", b"y"])
    hw.boot(b, [b"y", b"x"])
    assert a.pcr != b.pcr


def test_timing_attack_recovers_mac():
    oracle = hw.TimingOracle(b"secret key", constant_time=False)
    forged = hw.timing_attack(oracle, b"transfer 1000", tag_len=32)
    assert forged is not None and oracle.verify(b"transfer 1000", forged)[0]


def test_constant_time_compare_leaks_nothing():
    oracle = hw.TimingOracle(b"secret key", constant_time=True)
    times = {oracle.verify(b"m", bytes([b]) + b"\x00" * 31)[1] for b in range(256)}
    assert times == {32}
    assert hw.timing_attack(oracle, b"m") is None


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_rsa_crt_signature_correct(rsa_key):
    pub = rsa_key.public_key().public_numbers()
    m = 0x1234567890
    assert pow(hw.rsa_crt_sign(rsa_key, m), pub.e, pub.n) == m


def test_fault_attack_factors_modulus(rsa_key):
    m = 0xC0FFEE
    p = hw.fault_attack(rsa_key.public_key(), m, hw.rsa_crt_sign(rsa_key, m, fault=True))
    assert p == rsa_key.private_numbers().p


def test_fault_countermeasure(rsa_key):
    with pytest.raises(RuntimeError):
        hw.rsa_crt_sign_checked(rsa_key, 42, fault=True)
