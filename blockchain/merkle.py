"""Arbre de Merkle SHA-256.

Deux protections :
  - séparation de domaines : feuille = H(0x00 || données), nœud = H(0x01 || gauche || droite).
    Un nœud interne ne peut donc pas se faire passer pour une feuille (attaque par seconde préimage) ;
  - nombre impair de nœuds : le dernier est PROMU au niveau suivant, jamais dupliqué.
    La duplication (Bitcoin) rend [a,b,c] et [a,b,c,c] indiscernables (CVE-2012-2459).
"""
from __future__ import annotations

import hashlib

EMPTY_ROOT = hashlib.sha256(b"").digest()


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00" + data)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _next_level(level: list[bytes]) -> list[bytes]:
    nxt = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
    if len(level) % 2:
        nxt.append(level[-1])           # promotion
    return nxt


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return EMPTY_ROOT
    level = [leaf_hash(x) for x in leaves]
    while len(level) > 1:
        level = _next_level(level)
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[bytes, str]]:
    """Preuve d'appartenance de leaves[index] : liste de (hash frère, côté 'L' ou 'R')."""
    if not 0 <= index < len(leaves):
        raise IndexError("index de feuille hors limites")
    level = [leaf_hash(x) for x in leaves]
    idx, proof = index, []
    while len(level) > 1:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                proof.append((level[idx + 1], "R"))
        else:
            proof.append((level[idx - 1], "L"))
        level = _next_level(level)
        idx //= 2
    return proof


def verify_proof(leaf: bytes, proof: list[tuple[bytes, str]], root: bytes) -> bool:
    h = leaf_hash(leaf)
    for sibling, side in proof:
        if side == "L":
            h = node_hash(sibling, h)
        elif side == "R":
            h = node_hash(h, sibling)
        else:
            return False
    return h == root
