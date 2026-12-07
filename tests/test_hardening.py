"""Régressions issues de la revue : clés invalides, petit ordre, coordonnées non canoniques."""
import unittest

from sigcrypto import ecdsa, edwards as ed
from sigcrypto.field import is_prime
from sigcrypto.scheme import EcdsaSecp256k1, Ed25519
from sigcrypto.weierstrass import secp256k1


class TestHardening(unittest.TestCase):
    def test_private_key_range(self):
        for d in (0, secp256k1.n, secp256k1.n + 1):
            with self.assertRaises(ValueError):
                ecdsa.sign(secp256k1, d, b"m")
        for sk in (bytes(32), secp256k1.n.to_bytes(32, "big"), b"\x01" * 31):
            with self.assertRaises(ValueError):
                EcdsaSecp256k1().public_key(sk)

    def test_scheme_rejects_small_order_ed25519_key(self):
        for T in (ed.NEUTRAL, ed.from_affine(0, -1), ed.from_affine(ed.SQRT_M1, 0)):
            self.assertFalse(Ed25519().verify(ed.encode(T), b"m", ed.encode(T) + bytes(32)))
        self.assertFalse(Ed25519().verify(bytes(32), b"m", bytes(64)))

    def test_non_canonical_point_rejected(self):
        Gx, Gy = secp256k1.G
        self.assertFalse(secp256k1.is_on_curve((Gx + secp256k1.p, Gy)))

    def test_miller_rabin_documented_bound(self):
        # plus petit composite fort-pseudopremier aux 12 premières bases : hors borne annoncée
        self.assertEqual(399165290221 * 798330580441, 318665857834031151167461)
        self.assertTrue(is_prime(318665857834031151167461))   # faux positif connu, borne = 3,18e23


if __name__ == "__main__":
    unittest.main()
