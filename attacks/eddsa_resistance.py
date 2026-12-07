"""Pourquoi les attaques sur le nonce ECDSA ne s'appliquent pas à EdDSA telles quelles.

En ECDSA, k est choisi par le signataire (RFC 6979 le recommande, mais ne l'impose pas :
rien n'empêche une implémentation bogûe de tirer k au hasard faible, de le réutiliser, ou de
le dériver d'un compteur). En EdDSA, le nonce est TOUJOURS r = H(préfixe || message), un
sous-produit déterministe de la clé et du message, imposé par le SCHÉMA lui-même et non
laissé à l'implémentation. Tant que la graine est tirée correctement et SHA-512 se comporte
comme attendu, deux messages différents donnent, avec une probabilité écrasante, deux nonces
différents et sans relation exploitable : la réutilisation n'est possible que si le MÊME
message est signé deux fois, auquel cas la signature est IDENTIQUE (pas de fuite).
"""
from __future__ import annotations

from sigcrypto import eddsa


def deterministic_same_message_gives_same_signature(seed: bytes, msg: bytes) -> bool:
    """Signer deux fois le même message donne la même signature : rien à exploiter."""
    return eddsa.sign(seed, msg) == eddsa.sign(seed, msg)


def different_messages_give_unrelated_nonces(seed: bytes, msg1: bytes, msg2: bytes) -> bool:
    """Les R encodés (donc les nonces r, à un facteur près) diffèrent pour deux messages
    différents ; contrairement à ECDSA, cette propriété ne dépend d'aucun aléa externe."""
    sig1, sig2 = eddsa.sign(seed, msg1), eddsa.sign(seed, msg2)
    return sig1[:32] != sig2[:32]


def forging_a_fresh_nonce_requires_breaking_sha512(seed: bytes, msg: bytes, fake_prefix: bytes) -> bool:
    """Le nonce ne peut PAS être imposé de l'extérieur (pas de paramètre `k`) : la seule
    façon de rejouer l'attaque ECDSA serait de forcer SHA-512(préfixe || message) à une
    valeur choisie, ce qui est infaisable (résistance de SHA-512 à la préimage)."""
    a, real_prefix = eddsa.expand_seed(seed)
    return eddsa._h_mod_l(fake_prefix + msg) != eddsa._h_mod_l(real_prefix + msg)
