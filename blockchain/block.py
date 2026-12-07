"""Blocs : en-tête (hash précédent, racine de Merkle, nonce de minage, ...) + transactions."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace

from .merkle import merkle_root
from .transaction import Transaction


def meets_difficulty(block_hash: bytes, difficulty: int) -> bool:
    """Vrai si le hash commence par `difficulty` chiffres hexadécimaux égaux à 0."""
    full, odd = divmod(difficulty, 2)
    if block_hash[:full] != bytes(full):
        return False
    return not odd or block_hash[full] >> 4 == 0


@dataclass(frozen=True)
class BlockHeader:
    index: int
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int
    difficulty: int          # nombre de zéros hexadécimaux exigés
    miner: bytes             # clé publique qui reçoit la récompense (vide pour la genèse)
    nonce: int = 0           # NONCE DE MINAGE (à ne pas confondre avec le nonce de compte)

    def serialize_without_nonce(self) -> bytes:
        return (self.index.to_bytes(8, "big") + self.prev_hash + self.merkle_root
                + self.timestamp.to_bytes(8, "big") + self.difficulty.to_bytes(1, "big")
                + len(self.miner).to_bytes(1, "big") + self.miner)

    def serialize(self) -> bytes:
        return self.serialize_without_nonce() + self.nonce.to_bytes(8, "big")

    def hash(self) -> bytes:
        return hashlib.sha256(self.serialize()).digest()


def mine_header(header: BlockHeader) -> BlockHeader:
    """Preuve de travail : cherche un nonce de minage tel que le hash respecte la difficulté.
    En moyenne 16^difficulty essais."""
    base = header.serialize_without_nonce()
    for nonce in range(2**64):
        digest = hashlib.sha256(base + nonce.to_bytes(8, "big")).digest()
        if meets_difficulty(digest, header.difficulty):
            return replace(header, nonce=nonce)
    raise RuntimeError("espace de nonces épuisé")


@dataclass(frozen=True)
class Block:
    header: BlockHeader
    transactions: tuple = ()

    @property
    def hash(self) -> bytes:
        return self.header.hash()

    def compute_merkle_root(self) -> bytes:
        return merkle_root([tx.serialize() for tx in self.transactions])

    def to_dict(self) -> dict:
        h = self.header
        return {"index": h.index, "prev_hash": h.prev_hash.hex(), "merkle_root": h.merkle_root.hex(),
                "timestamp": h.timestamp, "difficulty": h.difficulty, "miner": h.miner.hex(),
                "nonce": h.nonce, "transactions": [tx.to_dict() for tx in self.transactions],
                "hash": self.hash.hex()}

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        header = BlockHeader(d["index"], bytes.fromhex(d["prev_hash"]), bytes.fromhex(d["merkle_root"]),
                             d["timestamp"], d["difficulty"], bytes.fromhex(d["miner"]), d["nonce"])
        return cls(header, tuple(Transaction.from_dict(t) for t in d["transactions"]))
