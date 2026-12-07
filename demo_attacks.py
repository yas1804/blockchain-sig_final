"""Démo de l'étape D : attaques sur les signatures.   python demo_attacks.py"""
import random
import time

from attacks.ecdsa_nonce import (digest_int, faulty_sign, recover_from_biased_nonces,
                                  recover_from_linear_nonces, recover_from_reused_nonce)
from attacks.eddsa_resistance import (deterministic_same_message_gives_same_signature,
                                       different_messages_give_unrelated_nonces)
from attacks.malleability import ecdsa_malleate, eddsa_malleate
from attacks.replay import (replay_blocked_by_account_nonce_even_with_enough_balance,
                            replay_succeeds_without_account_nonce)
from blockchain import Transaction
from sigcrypto import ecdsa, eddsa
from sigcrypto.ecdsa import verify as ecdsa_verify
from sigcrypto.eddsa import verify as eddsa_verify
from sigcrypto.weierstrass import secp256k1

rnd = random.Random(0)
c = secp256k1
d, Q = ecdsa.keygen()
print(f"Victime (ECDSA secp256k1) : clé privée d = {hex(d)[:14]}...\n")

print("=== 1. Nonce ECDSA réutilisé (ex. RNG cassé qui renvoie toujours la même valeur) ===")
k = rnd.randrange(1, c.n)
m1, m2 = b"Alice envoie 10 a Bob", b"Alice envoie 1000 a Mallory"
r, s1 = faulty_sign(c, d, m1, k)
_, s2 = faulty_sign(c, d, m2, k)
found = recover_from_reused_nonce(c, Q, digest_int(m1), digest_int(m2), r, s1, s2)
print(f"clé retrouvée avec seulement 2 signatures publiques : {found == d}")
print(f"contre-mesure : avec RFC 6979 (nonce dérivé de d et du message), l'attaque échoue "
      f"-> {recover_from_reused_nonce(c, Q, digest_int(m1), digest_int(m2), *ecdsa.sign(c, d, m1)[:1], *[ecdsa.sign(c, d, m1)[1], ecdsa.sign(c, d, m2)[1]]) is None}\n")

print("=== 2. Nonces liés (ex. compteur k, k+1, k+2, ... au lieu d'un aléa) ===")
k1 = rnd.randrange(1, c.n - 5)
sig1 = (digest_int(m1), *faulty_sign(c, d, m1, k1))
sig2 = (digest_int(m2), *faulty_sign(c, d, m2, k1 + 1))
print(f"clé retrouvée à partir de 2 signatures consécutives : "
      f"{recover_from_linear_nonces(c, Q, sig1, sig2, a=1, c=1) == d}\n")

print("=== 3. Nonces biaisés (ex. RNG qui ne remplit que les 192 bits de poids faible) ===")
bits, sigs = 192, []
for i in range(6):
    msg = b"tx%d" % i
    kk = rnd.randrange(1, 1 << bits)
    rr, ss = faulty_sign(c, d, msg, kk)
    sigs.append((digest_int(msg), rr, ss))
t0 = time.time()
found = recover_from_biased_nonces(c, Q, sigs, bits)
print(f"clé retrouvée par réduction de réseau (LLL) sur 6 signatures, biais de 64 bits : "
      f"{found == d} ({time.time()-t0:.2f}s)\n")

print("=== 4. Malléabilité : changer la signature sans la casser ===")
r, s = ecdsa.sign(c, d, b"Alice envoie 10 a Bob")
r2, s2 = ecdsa_malleate(c, r, s)
print(f"(r, s) et (r, n-s) sont TOUS DEUX mathématiquement valides : "
      f"{ecdsa_verify(c, Q, b'Alice envoie 10 a Bob', r2, s2, require_low_s=False)}")
print(f"-> la politique low-s de sigcrypto rejette (r, n-s) : "
      f"{not ecdsa_verify(c, Q, b'Alice envoie 10 a Bob', r2, s2)}")
seed, pk = eddsa.keygen()
sig = eddsa.sign(seed, b"m")
print(f"EdDSA : (R, S+L) vérifierait la même égalité de points, mais S < L est imposé "
      f"-> rejeté : {not eddsa_verify(pk, b'm', eddsa_malleate(sig))}\n")

print("=== 5. Rejeu de transaction ===")
sk, pk_a = eddsa.keygen()
_, pk_b = eddsa.keygen()
tx = Transaction.create("ed25519", sk, pk_b, 10, 1)
print(f"sans nonce de compte, solde suffisant pour 2 paiements -> rejeu réussi, double débit : "
      f"{replay_succeeds_without_account_nonce(tx, sender_balance=20)}")
print(f"avec le nonce de compte de blockchain.chain, MÊME solde confortable -> rejeu bloqué : "
      f"{replay_blocked_by_account_nonce_even_with_enough_balance(tx, sender_balance=20)}\n")

print("=== 6. Pourquoi EdDSA résiste par construction ===")
print("signer deux fois le même message donne une signature identique (rien à exploiter) :",
      deterministic_same_message_gives_same_signature(seed, b"m"))
print("deux messages différents -> deux nonces différents, sans aucun aléa externe :",
      different_messages_give_unrelated_nonces(seed, b"m1", b"m2"))
