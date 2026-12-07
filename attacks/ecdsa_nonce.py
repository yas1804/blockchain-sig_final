"""Attaques sur le nonce ECDSA : réutilisation, nonces liés, nonces biaisés.

Notations : s = k^-1 (z + r d) mod n  =>  s k = z + r d. Toutes les attaques résolvent cette
équation pour d. Les signatures « low-s » peuvent avoir été remplacées par (r, n - s), ce qui
change le signe de k : on essaie les deux signes de chaque s.
"""
from __future__ import annotations

import hashlib
from itertools import product

from sigcrypto.ecdsa import _bits2int, sign_digest
from sigcrypto.field import inv_mod
from sigcrypto.weierstrass import WeierstrassCurve, secp256k1

from .lll import lll


def digest_int(msg: bytes, curve: WeierstrassCurve = secp256k1) -> int:
    """z = hash SHA-256 du message, tronqué comme dans ecdsa.sign."""
    return _bits2int(hashlib.sha256(msg).digest(), curve.n.bit_length())


def _is_key(curve, Q, d) -> bool:
    return 1 <= d < curve.n and curve.mul(d, curve.G) == Q


# ---------- 1. même nonce pour deux messages ----------
def recover_from_reused_nonce(curve, Q, z1, z2, r, s1, s2):
    """Deux signatures (r, s1) sur z1 et (r, s2) sur z2 avec le MÊME k (donc même r).

        s1 k - s2 k = z1 - z2   =>   k = (z1 - z2) / (s1 - s2)
        d = (s1 k - z1) / r
    """
    n = curve.n
    for e1, e2 in product((1, -1), repeat=2):
        S1, S2 = e1 * s1 % n, e2 * s2 % n
        if (S1 - S2) % n == 0:
            continue
        k = (z1 - z2) * inv_mod((S1 - S2) % n, n) % n
        d = (S1 * k - z1) * inv_mod(r, n) % n
        if _is_key(curve, Q, d):
            return d
    return None


# ---------- 2. nonces liés par une relation affine (RNG faible : compteur, LCG...) ----------
def recover_from_linear_nonces(curve, Q, sig1, sig2, a: int = 1, c: int = 1):
    """Deux signatures dont les nonces vérifient k2 = a k1 + c (a, c connus).
    sig = (z, r, s). Exemple : nonces consécutifs (a = 1, c = 1).

        s1 k1 = z1 + r1 d,  s2 (a k1 + c) = z2 + r2 d   -> équation du premier degré en d.
    """
    n = curve.n
    (z1, r1, s1), (z2, r2, s2) = sig1, sig2
    for e1, e2 in product((1, -1), repeat=2):
        S1, S2 = e1 * s1 % n, e2 * s2 % n
        # k2 = a k1 + c  avec k1 = (z1 + r1 d)/S1  =>  d (S2 a r1/S1 - r2) = z2 - S2 c - S2 a z1/S1
        g = S2 * a * inv_mod(S1, n) % n
        denom = (g * r1 - r2) % n
        if denom == 0:
            continue
        d = (z2 - S2 * c - g * z1) * inv_mod(denom, n) % n
        if _is_key(curve, Q, d):
            return d
    return None


# ---------- 3. nonces biaisés : problème du nombre caché (HNP) par réseau euclidien ----------
def recover_from_biased_nonces(curve, Q, sigs, bound_bits: int):
    """sigs = [(z, r, s), ...], tous les nonces |k_i| < 2^bound_bits (par exemple 128 bits de
    poids fort à zéro). Méthode de Howgrave-Graham et Smart :

        k_i = s_i^-1 z_i + (s_i^-1 r_i) d  mod n   (à un signe près)
            = u_i + t_i d - c_i n,  avec k_i très petit.

    Le vecteur (n k_1, ..., n k_m, B d, n B) est anormalement court dans le réseau

        [ n^2 ........ 0    0   0 ]        (m lignes)
        [ n t_1 ... n t_m   B   0 ]
        [ n u_1 ... n u_m   0  n B]

    (B = 2^bound_bits), donc LLL le trouve et il donne d. Le signe de k_i n'a pas besoin d'être
    connu : le vecteur reste court qu'on ait k_i ou -k_i.
    """
    n, B, m = curve.n, 1 << bound_bits, len(sigs)
    t = [r * inv_mod(s, n) % n for _, r, s in sigs]
    u = [z * inv_mod(s, n) % n for z, _, s in sigs]
    basis = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = n * n
        basis.append(row)
    basis.append([n * x for x in t] + [B, 0])
    basis.append([n * x for x in u] + [0, n * B])
    for row in lll(basis):
        if row[m] % B == 0:
            for sign in (1, -1):
                d = sign * (row[m] // B) % n
                if _is_key(curve, Q, d):
                    return d
    return None


# ---------- utilitaires pour fabriquer des signatures défectueuses ----------
def faulty_sign(curve, d: int, msg: bytes, k: int):
    """Signature ECDSA (low-s) avec un nonce IMPOSÉ : ce que ferait un portefeuille bogué."""
    return sign_digest(curve, d, digest_int(msg, curve), k)
