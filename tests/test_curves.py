import random
import unittest

from sigcrypto import edwards as ed
from sigcrypto.weierstrass import INF, P256, secp256k1, toy17

# Table du rapport (section 2) : multiples de G = (5, 1) sur y^2 = x^3 + 2x + 2 mod 17.
TOY_TABLE = {1: (5, 1), 2: (6, 3), 3: (10, 6), 4: (3, 1), 5: (9, 16), 6: (16, 13),
             7: (0, 6), 8: (13, 7), 9: (7, 6), 10: (7, 11), 11: (13, 10), 12: (0, 11),
             13: (16, 4), 14: (9, 1), 15: (3, 16), 16: (10, 11), 17: (6, 14), 18: (5, 16)}


class TestWeierstrass(unittest.TestCase):
    def test_toy_table(self):
        for k, P in TOY_TABLE.items():
            self.assertEqual(toy17.mul(k, toy17.G), P)
        self.assertIs(toy17.mul(19, toy17.G), INF)

    def test_generators(self):
        for c in (secp256k1, P256):
            self.assertTrue(c.is_on_curve(c.G))
            self.assertIs(c.mul(c.n, c.G), INF)

    def test_group_laws(self):
        rnd = random.Random(1)
        c = secp256k1
        a, b = rnd.randrange(1, c.n), rnd.randrange(1, c.n)
        P, Q = c.mul(a, c.G), c.mul(b, c.G)
        self.assertEqual(c.add(P, Q), c.add(Q, P))
        self.assertEqual(c.add(c.add(P, Q), P), c.add(P, c.add(Q, P)))
        self.assertEqual(c.add(P, Q), c.mul(a + b, c.G))
        self.assertIs(c.add(P, c.neg(P)), INF)
        self.assertEqual(c.mul(a * b % c.n, c.G), c.mul(a, Q))

    def test_jacobian_matches_affine(self):
        rnd = random.Random(6)
        for c in (secp256k1, P256):
            for _ in range(10):
                k1, k2 = rnd.randrange(1, c.n), rnd.randrange(1, c.n)
                Q = c.mul(k2, c.G)
                self.assertEqual(c.mul(k1, c.G), c.mul_affine(k1, c.G))
                self.assertEqual(c.mul_add(k1, c.G, k2, Q), c.add(c.mul_affine(k1, c.G), c.mul_affine(k2, Q)))
        for k1 in range(40):                    # exhaustif sur la courbe jouet (cas particuliers)
            self.assertEqual(toy17.mul(k1, toy17.G), toy17.mul_affine(k1, toy17.G))
            for k2 in range(40):
                Q = toy17.mul(7, toy17.G)
                self.assertEqual(toy17.mul_add(k1, toy17.G, k2, Q),
                                 toy17.add(toy17.mul_affine(k1 % 19, toy17.G), toy17.mul_affine(k2 % 19, Q)))

    def test_compress_roundtrip(self):
        for k in (1, 2, 12345, secp256k1.n - 1):
            P = secp256k1.mul(k, secp256k1.G)
            self.assertEqual(secp256k1.decompress(secp256k1.compress(P)), P)


class TestEdwards(unittest.TestCase):
    def test_base_point(self):
        self.assertTrue(ed.is_on_curve(ed.B))
        self.assertTrue(ed.equal(ed.mul(ed.L, ed.B), ed.NEUTRAL))
        self.assertFalse(ed.equal(ed.mul(ed.L - 1, ed.B), ed.NEUTRAL))

    def test_complete_formula_has_no_special_case(self):
        P = ed.mul(123456789, ed.B)
        self.assertTrue(ed.equal(ed.add(P, ed.NEUTRAL), P))          # neutre
        self.assertTrue(ed.equal(ed.add(P, ed.neg(P)), ed.NEUTRAL))  # opposé
        self.assertTrue(ed.equal(ed.add(P, P), ed.mul(2, P)))        # doublement
        self.assertTrue(ed.is_on_curve(ed.add(P, P)))

    def test_group_laws(self):
        rnd = random.Random(2)
        a, b = rnd.randrange(1, ed.L), rnd.randrange(1, ed.L)
        P, Q = ed.mul(a, ed.B), ed.mul(b, ed.B)
        self.assertTrue(ed.equal(ed.add(P, Q), ed.mul(a + b, ed.B)))
        self.assertTrue(ed.equal(ed.mul(a * b % ed.L, ed.B), ed.mul(a, Q)))

    def test_encode_decode(self):
        for k in (1, 2, 7, 10**30):
            P = ed.mul(k, ed.B)
            self.assertTrue(ed.equal(ed.decode(ed.encode(P)), P))
        self.assertIsNone(ed.decode(b"\xff" * 32))                  # y >= p
        self.assertIsNone(ed.decode(b"\x00" * 31))                  # mauvaise longueur

    def test_small_order_points(self):
        # (0, -1) est d'ordre 2 ; (sqrt(-1), 0) est d'ordre 4 ; le neutre est d'ordre 1.
        order2 = ed.from_affine(0, -1)
        order4 = ed.from_affine(ed.SQRT_M1, 0)
        for T in (ed.NEUTRAL, order2, order4):
            self.assertTrue(ed.is_on_curve(T))
            self.assertTrue(ed.is_small_order(T))
        self.assertTrue(ed.equal(ed.add(order2, order2), ed.NEUTRAL))
        self.assertTrue(ed.equal(ed.mul(4, order4), ed.NEUTRAL))
        self.assertFalse(ed.equal(ed.mul(2, order4), ed.NEUTRAL))
        self.assertFalse(ed.is_small_order(ed.B))


if __name__ == "__main__":
    unittest.main()
