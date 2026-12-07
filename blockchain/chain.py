"""État du registre, validation des blocs et de la chaîne, mempool, minage.

Modèle de comptes (comme Ethereum) :
  - solde par clé publique, alimenté par la récompense de minage (BLOCK_REWARD) ;
  - nonce de compte par expéditeur : la transaction doit porter exactement dernier_nonce + 1
    (anti-rejeu : une transaction valide re-diffusée est refusée).
"""
from __future__ import annotations

import json
import time

from .block import Block, BlockHeader, meets_difficulty, mine_header
from .errors import ValidationError
from .merkle import EMPTY_ROOT, merkle_root
from .transaction import PK_LEN, Transaction

BLOCK_REWARD = 50
MAX_TXS_PER_BLOCK = 1000
MAX_FUTURE_DRIFT = 2 * 3600          # un bloc ne peut pas être daté de plus de 2 h dans le futur
ZERO_HASH = bytes(32)


class State:
    """Soldes et nonces de compte. Les validations travaillent sur des copies."""

    def __init__(self, balances=None, nonces=None):
        self.balances: dict[bytes, int] = dict(balances or {})
        self.nonces: dict[bytes, int] = dict(nonces or {})   # dernier nonce utilisé par compte

    def copy(self) -> "State":
        return type(self)(self.balances, self.nonces)

    def apply_tx(self, tx: Transaction) -> None:
        """Valide `tx` contre l'état courant puis l'applique. Lève ValidationError sinon."""
        tx.check_format()
        if not tx.verify_signature():
            raise ValidationError("signature invalide")
        expected = self.nonces.get(tx.sender, 0) + 1
        if tx.nonce != expected:
            raise ValidationError(f"nonce de compte {tx.nonce}, attendu {expected} (rejeu ou trou)")
        if self.balances.get(tx.sender, 0) < tx.amount:
            raise ValidationError("solde insuffisant")
        self.balances[tx.sender] -= tx.amount
        self.balances[tx.recipient] = self.balances.get(tx.recipient, 0) + tx.amount
        self.nonces[tx.sender] = tx.nonce

    def reward(self, miner: bytes) -> None:
        self.balances[miner] = self.balances.get(miner, 0) + BLOCK_REWARD


def make_genesis(difficulty: int) -> Block:
    """Bloc de genèse déterministe : pas de transaction, pas de récompense."""
    header = BlockHeader(0, ZERO_HASH, EMPTY_ROOT, 0, difficulty, b"")
    return Block(mine_header(header), ())


def validate_block(block: Block, prev: Block, state: State, difficulty: int, now: int) -> State:
    """Valide `block` à la suite de `prev` et renvoie le nouvel état. Les contrôles bon marché
    passent avant les vérifications de signatures."""
    h = block.header
    if h.index != prev.header.index + 1:
        raise ValidationError("index non consécutif")
    if h.prev_hash != prev.hash:
        raise ValidationError("hash précédent incorrect (chaînage rompu)")
    if h.difficulty != difficulty:
        raise ValidationError("difficulté différente de celle du réseau")
    if not meets_difficulty(block.hash, difficulty):
        raise ValidationError("preuve de travail invalide")
    if len(block.transactions) > MAX_TXS_PER_BLOCK:
        raise ValidationError("trop de transactions")
    if block.compute_merkle_root() != h.merkle_root:
        raise ValidationError("racine de Merkle incorrecte")
    if h.timestamp < prev.header.timestamp:
        raise ValidationError("horodatage antérieur à celui du bloc précédent")
    if h.timestamp > now + MAX_FUTURE_DRIFT:
        raise ValidationError("horodatage trop loin dans le futur")
    if len(h.miner) not in set(PK_LEN.values()):
        raise ValidationError("clé du mineur invalide")
    new_state = state.copy()
    seen = set()
    for tx in block.transactions:
        tid = tx.txid()
        if tid in seen:
            raise ValidationError("transaction en double dans le bloc")
        seen.add(tid)
        new_state.apply_tx(tx)
    new_state.reward(h.miner)
    return new_state


def validate_chain(blocks: list[Block], difficulty: int, now: int) -> State:
    """Revalide toute la chaîne depuis la genèse et renvoie l'état final."""
    if not blocks or blocks[0] != make_genesis(difficulty):
        raise ValidationError("bloc de genèse incorrect")
    state = State()
    for prev, block in zip(blocks, blocks[1:]):
        state = validate_block(block, prev, state, difficulty, now)
    return state


class Blockchain:
    def __init__(self, difficulty: int = 3, clock=time.time):
        self.difficulty = difficulty
        self._clock = clock
        self.blocks: list[Block] = [make_genesis(difficulty)]
        self.state = State()
        self.mempool: list[Transaction] = []

    # ---------- lecture ----------
    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    def balance_of(self, pk: bytes) -> int:
        return self.state.balances.get(pk, 0)

    def next_nonce(self, pk: bytes) -> int:
        """Nonce à mettre dans la prochaine transaction de `pk` (mempool compris)."""
        n = self.state.nonces.get(pk, 0)
        for tx in self.mempool:
            if tx.sender == pk:
                n = max(n, tx.nonce)
        return n + 1

    # ---------- mempool ----------
    def _pending_state(self) -> State:
        st = self.state.copy()
        for tx in self.mempool:
            st.apply_tx(tx)
        return st

    def submit(self, tx: Transaction) -> bytes:
        """Ajoute `tx` au mempool après validation complète. Renvoie son txid."""
        st = self._pending_state()
        st.apply_tx(tx)                       # lève ValidationError si invalide
        self.mempool.append(tx)
        return tx.txid()

    # ---------- blocs ----------
    def add_block(self, block: Block) -> None:
        """Valide un bloc (local ou reçu d'un pair) et l'ajoute à la chaîne."""
        self.state = validate_block(block, self.tip, self.state, self.difficulty, int(self._clock()))
        self.blocks.append(block)
        included = {tx.txid() for tx in block.transactions}
        self.mempool = [tx for tx in self.mempool if tx.txid() not in included]
        remaining, self.mempool = self.mempool, []
        for tx in remaining:                  # écarte ce qui n'est plus valable
            try:
                self.submit(tx)
            except ValidationError:
                pass

    def mine_block(self, miner: bytes) -> Block:
        """Regroupe les transactions valides du mempool, cherche le nonce de minage, ajoute le bloc."""
        st, txs = self.state.copy(), []
        for tx in self.mempool:
            if len(txs) == MAX_TXS_PER_BLOCK:
                break
            try:
                st.apply_tx(tx)
                txs.append(tx)
            except ValidationError:
                continue
        block = Block(BlockHeader(self.tip.header.index + 1, self.tip.hash, merkle_root([tx.serialize() for tx in txs]),
                                  max(int(self._clock()), self.tip.header.timestamp),
                                  self.difficulty, miner), tuple(txs))
        block = Block(mine_header(block.header), block.transactions)
        self.add_block(block)
        return block

    # ---------- vérification complète ----------
    def is_valid(self) -> bool:
        try:
            validate_chain(self.blocks, self.difficulty, int(self._clock()))
            return True
        except ValidationError:
            return False

    # ---------- JSON ----------
    def to_json(self) -> str:
        return json.dumps({"difficulty": self.difficulty, "blocks": [b.to_dict() for b in self.blocks]}, indent=1)

    @classmethod
    def from_json(cls, text: str, clock=time.time) -> "Blockchain":
        d = json.loads(text)
        chain = cls(d["difficulty"], clock)
        blocks = [Block.from_dict(b) for b in d["blocks"]]
        chain.state = validate_chain(blocks, chain.difficulty, int(clock()))   # refuse une chaîne invalide
        chain.blocks = blocks
        return chain
