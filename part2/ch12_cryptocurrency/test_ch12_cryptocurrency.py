import copy

import pytest

import cryptocurrency as cc


def test_merkle_inclusion_proofs():
    items = [f"tx{i}".encode() for i in range(7)]
    root = cc.merkle_root(items)
    for i, it in enumerate(items):
        proof = cc.merkle_proof(items, i)
        assert len(proof) == 3
        assert cc.merkle_verify(root, it, proof)
    assert not cc.merkle_verify(root, b"tx99", cc.merkle_proof(items, 0))


def test_proof_of_work_target():
    b = cc.mine(cc.Block(b"\x00" * 32, []), 10)
    assert b.hash()[0] == 0 and b.hash()[1] < 0x40


@pytest.fixture(scope="module")
def setup():
    alice, bob = cc.Wallet(), cc.Wallet()
    chain = cc.Chain(difficulty_bits=10)
    chain.add_block(alice.address, [])
    chain.add_block(bob.address, [alice.pay(bob.address, 20, 0)])
    return chain, alice, bob


def test_payments_and_balances(setup):
    chain, alice, bob = setup
    bal, _ = chain.balances()
    assert bal[alice.address] == 30 and bal[bob.address] == 70
    assert chain.validate()


def test_double_spend_and_replay_rejected(setup):
    chain, alice, bob = setup
    with pytest.raises(ValueError, match="nonce"):
        chain.add_block(bob.address, [alice.pay(bob.address, 20, 0)])  # 이미 쓴 nonce
    with pytest.raises(ValueError, match="잔액"):
        chain.add_block(bob.address, [alice.pay(bob.address, 999, 1)])


def test_forged_signature_rejected(setup):
    chain, alice, bob = setup
    tx = bob.pay(bob.address, 10, 0)
    tx["from"] = alice.address  # Alice 돈을 Bob 서명으로 쓰려는 시도
    with pytest.raises(ValueError, match="서명"):
        chain.add_block(bob.address, [tx])


def test_tampering_with_history_is_detected(setup):
    chain, _, _ = setup
    forged = copy.deepcopy(chain)
    forged.blocks[2].txs[1]["amount"] = 1
    assert not forged.validate()  # 머클 루트, 블록 해시 연결이 모두 깨진다


def test_longest_chain_has_more_work(setup):
    chain, alice, _ = setup
    fork = copy.deepcopy(chain)
    fork.blocks = fork.blocks[:2]
    assert chain.work() > fork.work()
