"""Étape D : les attaques réussissent exactement là où la contre-mesure manque, et échouent
dès que le code réel (sigcrypto / blockchain) est utilisé."""
import random
import unittest

from attacks.ecdsa_nonce import (digest_int, faulty_sign, recover_from_biased_nonces,
                                  recover_from_linear_nonces, recover_from_reused_nonce)
from attacks.eddsa_resistance import (deterministic_same_message_gives_same_signature,
                                       different_messages_give_unrelated_nonces,
                                       forging_a_fresh_nonce_requires_breaking_sha512)
from attacks.malleability import (ecdsa_malleability_breaks_txid_without_breaking_signature,
                                   eddsa_malleate)
from attacks.replay import (replay_blocked_by_account_nonce_even_with_enough_balance,
                            replay_blocked_with_account_nonce,
                            replay_succeeds_without_account_nonce)
from blockchain import Transaction
from sigcrypto import ecdsa, eddsa
from sigcrypto.eddsa import verify as eddsa_verify
from sigcrypto.weierstrass import secp256k1, toy17


class TestEcdsaNonceAttacks(unittest.TestCase):
    def setUp(self):
        self.rnd = random.Random(2026)
        self.d, self.Q = ecdsa.keygen()

    def test_reused_nonce_recovers_key(self):
        k = self.rnd.randrange(1, secp256k1.n)
        m1, m2 = b"paiement A", b"paiement B"
        r1, s1 = faulty_sign(secp256k1, self.d, m1, k)
        r2, s2 = faulty_sign(secp256k1, self.d, m2, k)
        self.assertEqual(r1, r2)
        found = recover_from_reused_nonce(secp256k1, self.Q, digest_int(m1), digest_int(m2), r1, s1, s2)
        self.assertEqual(found, self.d)

    def test_reused_nonce_on_toy_curve_matches_report_example(self):
        # d = 7, Q = (0, 6), z = 10, k = 3 -> (r, s) = (10, 14) (synthèse, section 3)
        d, Q = 7, toy17.mul(7, toy17.G)
        r, s = ecdsa.sign_digest(toy17, d, 10, 3, low_s=False)
        self.assertEqual((r, s), (10, 14))
        r2, s2 = ecdsa.sign_digest(toy17, d, 11, 3, low_s=False)   # même k, z différent
        found = recover_from_reused_nonce(toy17, Q, 10, 11, r, s, s2)
        self.assertEqual(found, d)

    def test_no_recovery_with_fresh_rfc6979_nonces(self):
        """RFC 6979 : un nonce différent par message -> l'attaque ne trouve rien."""
        m1, m2 = b"paiement A", b"paiement B"
        r1, s1 = ecdsa.sign(secp256k1, self.d, m1)
        r2, s2 = ecdsa.sign(secp256k1, self.d, m2)
        self.assertNotEqual(r1, r2)                      # pas le même nonce -> pas exploitable tel quel
        found = recover_from_reused_nonce(secp256k1, self.Q, digest_int(m1), digest_int(m2), r1, s1, s2)
        self.assertIsNone(found)

    def test_linear_nonces_recover_key(self):
        k1 = self.rnd.randrange(1, secp256k1.n - 5)
        m1, m2 = b"tx1", b"tx2"
        sig1 = (digest_int(m1), *faulty_sign(secp256k1, self.d, m1, k1))
        sig2 = (digest_int(m2), *faulty_sign(secp256k1, self.d, m2, k1 + 1))   # compteur
        found = recover_from_linear_nonces(secp256k1, self.Q, sig1, sig2, a=1, c=1)
        self.assertEqual(found, self.d)

    def test_biased_nonces_recover_key_above_threshold(self):
        """64 bits de biais (nonce < 2^192), 6 signatures : la réduction de réseau retrouve d."""
        bits, m = 192, 6
        sigs = []
        for i in range(m):
            msg = b"m%d" % i
            k = self.rnd.randrange(1, 1 << bits)
            r, s = faulty_sign(secp256k1, self.d, msg, k)
            sigs.append((digest_int(msg), r, s))
        self.assertEqual(recover_from_biased_nonces(secp256k1, self.Q, sigs, bits), self.d)

    def test_no_recovery_without_bias(self):
        """Si le nonce est réellement sur 256 bits (RFC 6979), la borne annoncée est fausse
        et l'attaque ne doit PAS retourner la bonne clé par accident."""
        sigs = []
        for i in range(6):
            msg = b"m%d" % i
            r, s = ecdsa.sign(secp256k1, self.d, msg)
            sigs.append((digest_int(msg), r, s))
        found = recover_from_biased_nonces(secp256k1, self.Q, sigs, bound_bits=192)
        self.assertNotEqual(found, self.d)


class TestMalleability(unittest.TestCase):
    def test_ecdsa_low_s_blocks_malleability(self):
        d, Q = ecdsa.keygen()
        r, s = ecdsa.sign(secp256k1, d, b"m")
        self.assertTrue(ecdsa_malleability_breaks_txid_without_breaking_signature(
            secp256k1, Q, digest_int(b"m"), r, s))

    def test_eddsa_S_plus_L_rejected(self):
        seed, pk = eddsa.keygen()
        sig = eddsa.sign(seed, b"m")
        self.assertTrue(eddsa_verify(pk, b"m", sig))
        self.assertFalse(eddsa_verify(pk, b"m", eddsa_malleate(sig)))


class TestReplay(unittest.TestCase):
    def setUp(self):
        sk, self.pk = eddsa.keygen()
        self.tx = Transaction.create("ed25519", sk, eddsa.keygen()[1], 10, 1)

    def test_replay_succeeds_without_nonce_even_with_balance_check(self):
        self.assertTrue(replay_succeeds_without_account_nonce(self.tx, sender_balance=20))

    def test_account_nonce_blocks_replay_despite_sufficient_balance(self):
        self.assertTrue(replay_blocked_by_account_nonce_even_with_enough_balance(self.tx, sender_balance=20))

    def test_account_nonce_blocks_replay(self):
        self.assertTrue(replay_blocked_with_account_nonce(self.tx))


class TestEddsaResistance(unittest.TestCase):
    def test_deterministic_signature_no_leak_on_repeat(self):
        seed = eddsa.keygen()[0]
        self.assertTrue(deterministic_same_message_gives_same_signature(seed, b"m"))

    def test_different_messages_unrelated_nonces(self):
        seed = eddsa.keygen()[0]
        self.assertTrue(different_messages_give_unrelated_nonces(seed, b"m1", b"m2"))

    def test_nonce_not_externally_controllable(self):
        seed = eddsa.keygen()[0]
        self.assertTrue(forging_a_fresh_nonce_requires_breaking_sha512(seed, b"m", b"\\x00" * 32))


if __name__ == "__main__":
    unittest.main()
