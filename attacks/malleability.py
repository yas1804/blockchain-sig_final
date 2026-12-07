"""Malléabilité des signatures : transformer une signature valide en une autre, toujours
valide, pour le MÊME message et la MÊME clé. Dangereux si le txid inclut la signature
(cf. transaction.Transaction.txid) : un tiers peut changer l'identifiant sans l'accord du
signataire, ce qui casse des protocoles qui référencent une transaction par son txid avant
qu'elle soit minée (ex. transactions en chaîne, canaux de paiement).
"""
from __future__ import annotations

from sigcrypto import edwards as ed
from sigcrypto.ecdsa import verify_digest
from sigcrypto.eddsa import verify as eddsa_verify
from sigcrypto.weierstrass import WeierstrassCurve, secp256k1


def ecdsa_malleate(curve: WeierstrassCurve, r: int, s: int):
    """(r, n - s) vérifie la MÊME équation que (r, s) : s et -s jouent le même rôle dans
    s k = z + r d, car s k = -s (-k) et R a pour abscisse celle de -R (inverse additif, même x)."""
    return r, (curve.n - s) % curve.n


def ecdsa_malleability_breaks_txid_without_breaking_signature(curve, Q, z, r, s):
    r2, s2 = ecdsa_malleate(curve, r, s)
    both_without_policy = (verify_digest(curve, Q, z, r, s, require_low_s=False)
                           and verify_digest(curve, Q, z, r2, s2, require_low_s=False))
    low_s_blocks_it = not verify_digest(curve, Q, z, r2, s2, require_low_s=True)
    return both_without_policy and low_s_blocks_it


def eddsa_malleate(sig: bytes) -> bytes:
    """S + L a la même image que S modulo L, donc S*B est inchangé : sans le contrôle
    S < L (déjà présent dans sigcrypto.eddsa.verify), (R, S+L) resterait acceptée."""
    R, S = sig[:32], int.from_bytes(sig[32:], "little")
    return R + (S + ed.L).to_bytes(32, "little")
