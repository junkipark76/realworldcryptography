"""12장 암호화폐 예제: 서명된 거래, 머클 트리, 작업 증명 블록체인, 이중 지불·변조 탐지."""
import hashlib
import json
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def h(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()  # 비트코인식 이중 SHA-256


# --- 머클 트리 -----------------------------------------------------------------
# 리프와 내부 노드에 다른 접두어를 붙여 둘을 혼동시키는 2차 원상 공격을 막는다 (RFC 6962 방식).
def _leaf(x: bytes) -> bytes:
    return h(b"\x00" + x)


def _node(a: bytes, b: bytes) -> bytes:
    return h(b"\x01" + a + b)


def merkle_root(items: list[bytes]) -> bytes:
    level = [_leaf(x) for x in items] or [h(b"")]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(items: list[bytes], index: int) -> list[tuple[bytes, bool]]:
    """경로상의 형제 노드 목록 (형제가 오른쪽이면 True). 크기는 O(log n)."""
    level, proof = [_leaf(x) for x in items], []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = index ^ 1
        proof.append((level[sib], sib > index))
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    return proof


def merkle_verify(root: bytes, item: bytes, proof: list[tuple[bytes, bool]]) -> bool:
    acc = _leaf(item)
    for sib, right in proof:
        acc = _node(acc, sib) if right else _node(sib, acc)
    return acc == root


# --- 계정과 거래 ---------------------------------------------------------------
class Wallet:
    def __init__(self):
        self._sk = ed25519.Ed25519PrivateKey.generate()
        self.address = self._sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def pay(self, to: str, amount: int, nonce: int) -> dict:
        tx = {"from": self.address, "to": to, "amount": amount, "nonce": nonce}
        return dict(tx, sig=self._sk.sign(_tx_bytes(tx)).hex())


def _tx_bytes(tx: dict) -> bytes:
    body = {k: tx[k] for k in ("from", "to", "amount", "nonce")}
    return json.dumps(body, sort_keys=True).encode()


def tx_valid_signature(tx: dict) -> bool:
    try:
        pk = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(tx["from"]))
        pk.verify(bytes.fromhex(tx["sig"]), _tx_bytes(tx))
        return True
    except (InvalidSignature, ValueError):
        return False


# --- 블록체인 (작업 증명) -------------------------------------------------------
@dataclass
class Block:
    prev: bytes
    txs: list[dict]
    nonce: int = 0
    root: bytes = field(init=False)

    def __post_init__(self):
        self.root = merkle_root([json.dumps(t, sort_keys=True).encode() for t in self.txs])

    def header(self) -> bytes:
        return self.prev + self.root + self.nonce.to_bytes(8, "big")

    def hash(self) -> bytes:
        return h(self.header())


def meets_target(digest: bytes, difficulty_bits: int) -> bool:
    return int.from_bytes(digest, "big") >> (256 - difficulty_bits) == 0


def mine(block: Block, difficulty_bits: int) -> Block:
    """해시가 목표값보다 작아질 때까지 nonce를 바꾼다. 평균 2^difficulty 번 시도."""
    while not meets_target(block.hash(), difficulty_bits):
        block.nonce += 1
    return block


class Chain:
    REWARD = 50

    def __init__(self, difficulty_bits: int = 12):
        self.difficulty = difficulty_bits
        self.blocks: list[Block] = [mine(Block(b"\x00" * 32, []), difficulty_bits)]

    def balances(self, blocks=None) -> tuple[dict, dict]:
        bal, nonces = {}, {}
        for b in (blocks or self.blocks)[1:]:
            for tx in b.txs:
                self._apply(tx, bal, nonces)
        return bal, nonces

    def _apply(self, tx: dict, bal: dict, nonces: dict):
        if tx["from"] == "coinbase":  # 채굴 보상: 새 코인 발행
            if tx["amount"] != self.REWARD:
                raise ValueError("잘못된 보상")
        else:
            if not tx_valid_signature(tx):
                raise ValueError("서명 불일치")
            if tx["nonce"] != nonces.get(tx["from"], 0):
                raise ValueError("nonce 불일치 (재생/이중 지불)")
            if bal.get(tx["from"], 0) < tx["amount"] or tx["amount"] <= 0:
                raise ValueError("잔액 부족")
            bal[tx["from"]] -= tx["amount"]
            nonces[tx["from"]] = tx["nonce"] + 1
        bal[tx["to"]] = bal.get(tx["to"], 0) + tx["amount"]

    def add_block(self, miner: str, txs: list[dict]) -> Block:
        coinbase = {"from": "coinbase", "to": miner, "amount": self.REWARD, "nonce": len(self.blocks)}
        block = Block(self.blocks[-1].hash(), [coinbase, *txs])
        bal, nonces = self.balances()
        for tx in txs:
            self._apply(tx, bal, nonces)  # 예외가 나면 블록을 만들지 않는다
        self.blocks.append(mine(block, self.difficulty))
        return block

    def validate(self) -> bool:
        for prev, cur in zip(self.blocks, self.blocks[1:]):
            if cur.prev != prev.hash() or not meets_target(cur.hash(), self.difficulty):
                return False
            if cur.root != Block(cur.prev, cur.txs).root:
                return False
        try:
            self.balances()
        except ValueError:
            return False
        return True

    def work(self) -> int:
        return len(self.blocks) * 2**self.difficulty  # 누적 작업량: 포크 선택 기준 (최장 체인 규칙)
