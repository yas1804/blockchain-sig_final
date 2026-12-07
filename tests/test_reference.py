"""Compare le from scratch avec la bibliothèque `cryptography` (ignoré si absente)."""
import unittest

try:
    from sigcrypto.reference import ReferenceEcdsaSecp256k1, ReferenceEd25519
    HAVE_REF = True
except ImportError:
    HAVE_REF = False

from sigcrypto.scheme import EcdsaSecp256k1, Ed25519


@unittest.skipUnless(HAVE_REF, "bibliothèque cryptography absente")
class TestAgainstReference(unittest.TestCase):
    def test_ed25519_identical_bytes(self):
        mine, ref = Ed25519(), ReferenceEd25519()
        for i in range(20):
            sk, pk = mine.keygen()
            msg = b"message %d" % i * (i + 1)
            self.assertEqual(ref.public_key(sk), pk)
            self.assertEqual(ref.sign(sk, msg), mine.sign(sk, msg))     # EdDSA est déterministe
            self.assertTrue(ref.verify(pk, msg, mine.sign(sk, msg)))
            self.assertTrue(mine.verify(pk, msg, ref.sign(sk, msg)))

    def test_ecdsa_cross_verification(self):
        mine, ref = EcdsaSecp256k1(), ReferenceEcdsaSecp256k1()
        for i in range(10):
            sk, pk = mine.keygen()
            msg = b"tx %d" % i
            self.assertEqual(ref.public_key(sk), pk)
            self.assertTrue(ref.verify(pk, msg, mine.sign(sk, msg)))     # ma signature, leur vérif
            sig = ref.sign(sk, msg)                                      # signature aléatoire d'OpenSSL
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            from sigcrypto.weierstrass import secp256k1
            if s > secp256k1.n // 2:                                     # normalisation low-s
                sig = sig[:32] + (secp256k1.n - s).to_bytes(32, "big")
            self.assertTrue(mine.verify(pk, msg, sig))                   # leur signature, ma vérif

    def test_rejections_agree(self):
        mine, ref = Ed25519(), ReferenceEd25519()
        sk, pk = mine.keygen()
        sig = mine.sign(sk, b"m")
        for bad_msg in (b"x", b""):
            self.assertEqual(mine.verify(pk, bad_msg, sig), ref.verify(pk, bad_msg, sig))


if __name__ == "__main__":
    unittest.main()
