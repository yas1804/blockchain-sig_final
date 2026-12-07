import unittest

import random

from sigcrypto.field import Barrett, Montgomery, inv_mod, is_prime, pow_mod, sqrt_mod
from sigcrypto.weierstrass import secp256k1
from sigcrypto import edwards as ed


class TestField(unittest.TestCase):
    def test_inverse(self):
        for p in (17, secp256k1.p, ed.FIELD_P):
            for a in (1, 2, 3, 12345, p - 1):
                self.assertEqual(a * inv_mod(a, p) % p, 1)

    def test_inverse_non_invertible(self):
        with self.assertRaises(ZeroDivisionError):
            inv_mod(6, 9)
        with self.assertRaises(ZeroDivisionError):
            inv_mod(0, 17)

    def test_sqrt_both_congruences(self):
        # secp256k1 : p = 3 mod 4 ; Ed25519 : p = 5 mod 8 (Tonelli-Shanks complet)
        for p in (secp256k1.p, ed.FIELD_P, 41):
            for x in (2, 99, 123456789):
                a = x * x % p
                r = sqrt_mod(a, p)
                self.assertEqual(r * r % p, a)

    def test_sqrt_non_residue(self):
        with self.assertRaises(ValueError):
            sqrt_mod(3, 7)

    def test_is_prime(self):
        for p in (2, 17, 19, secp256k1.p, secp256k1.n, ed.FIELD_P, ed.L):
            self.assertTrue(is_prime(p))
        for c in (1, 15, 561, 2**255 - 18, secp256k1.p - 2 * 3):
            self.assertFalse(is_prime(c))


class TestFastReduction(unittest.TestCase):
    MODULI = (17, 65537, secp256k1.p, secp256k1.n, ed.FIELD_P, ed.L)

    def test_pow_mod_matches_builtin(self):
        rnd = random.Random(3)
        for m in self.MODULI:
            for _ in range(20):
                a, e = rnd.randrange(m), rnd.randrange(2**256)
                self.assertEqual(pow_mod(a, e, m), pow(a, e, m))
        self.assertEqual(pow_mod(5, 0, 7), 1)
        with self.assertRaises(ValueError):
            pow_mod(2, -1, 7)

    def test_barrett(self):
        rnd = random.Random(4)
        for m in self.MODULI:
            b = Barrett(m)
            for x in (0, 1, m - 1, m, m * m - 1) + tuple(rnd.randrange(m * m) for _ in range(200)):
                self.assertEqual(b.reduce(x), x % m)
        with self.assertRaises(ValueError):
            Barrett(17).reduce(17 * 17)

    def test_montgomery(self):
        rnd = random.Random(5)
        for m in self.MODULI[1:] + (17,):
            M = Montgomery(m)
            for _ in range(100):
                a, b = rnd.randrange(m), rnd.randrange(m)
                self.assertEqual(M.from_mont(M.to_mont(a)), a)
                self.assertEqual(M.from_mont(M.mul(M.to_mont(a), M.to_mont(b))), a * b % m)
            e = rnd.randrange(2**256)
            self.assertEqual(M.pow(a, e), pow(a, e, m))
        with self.assertRaises(ValueError):
            Montgomery(16)


if __name__ == "__main__":
    unittest.main()
