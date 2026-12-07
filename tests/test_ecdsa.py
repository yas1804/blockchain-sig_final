import hashlib
import unittest

from sigcrypto import ecdsa
from sigcrypto.weierstrass import P256, secp256k1, toy17

X_P256 = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721


class TestRfc6979(unittest.TestCase):
    """Vecteurs officiels RFC 6979, annexe A.2.5 (P-256, SHA-256)."""

    def check(self, msg, k, r, s):
        h1 = hashlib.sha256(msg).digest()
        self.assertEqual(ecdsa.rfc6979_nonce(X_P256, h1, P256.n), k)
        self.assertEqual(ecdsa.sign_digest(P256, X_P256, int.from_bytes(h1, "big"), k, low_s=False), (r, s))
        Q = P256.mul(X_P256, P256.G)
        self.assertEqual(Q[0], 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6)
        self.assertTrue(ecdsa.verify(P256, Q, msg, r, s, require_low_s=False))

    def test_sample(self):
        self.check(b"sample",
                   0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
                   0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                   0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)

    def test_test(self):
        self.check(b"test",
                   0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
                   0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
                   0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083)


class TestSecp256k1(unittest.TestCase):
    def test_satoshi_vector(self):
        # Vecteur largement utilisé (RFC 6979 + SHA-256 sur secp256k1), signature low-s.
        msg = b"Satoshi Nakamoto"
        h1 = hashlib.sha256(msg).digest()
        self.assertEqual(ecdsa.rfc6979_nonce(1, h1, secp256k1.n),
                         0x8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15)
        r, s = ecdsa.sign(secp256k1, 1, msg)
        self.assertEqual(f"{r:064x}{s:064x}",
                         "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
                         "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5")

    def test_sign_verify_roundtrip(self):
        d, Q = ecdsa.keygen()
        r, s = ecdsa.sign(secp256k1, d, b"hello")
        self.assertTrue(ecdsa.verify(secp256k1, Q, b"hello", r, s))
        self.assertFalse(ecdsa.verify(secp256k1, Q, b"hellp", r, s))
        self.assertFalse(ecdsa.verify(secp256k1, Q, b"hello", r, s ^ 1))
        self.assertFalse(ecdsa.verify(secp256k1, Q, b"hello", 0, s))
        self.assertFalse(ecdsa.verify(secp256k1, Q, b"hello", r, 0))

    def test_deterministic(self):
        d, _ = ecdsa.keygen()
        self.assertEqual(ecdsa.sign(secp256k1, d, b"m"), ecdsa.sign(secp256k1, d, b"m"))
        self.assertNotEqual(ecdsa.sign(secp256k1, d, b"m"), ecdsa.sign(secp256k1, d, b"m2"))

    def test_malleability_and_low_s(self):
        d, Q = ecdsa.keygen()
        r, s = ecdsa.sign(secp256k1, d, b"tx")
        self.assertLessEqual(s, secp256k1.n // 2)
        s2 = secp256k1.n - s                     # (r, n - s) vérifie aussi...
        self.assertTrue(ecdsa.verify(secp256k1, Q, b"tx", r, s2, require_low_s=False))
        self.assertFalse(ecdsa.verify(secp256k1, Q, b"tx", r, s2))   # ...sauf avec low-s

    def test_rejects_invalid_public_key(self):
        _, Q = ecdsa.keygen()
        r, s = ecdsa.sign(secp256k1, 5, b"m")
        self.assertFalse(ecdsa.verify(secp256k1, (Q[0], (Q[1] + 1) % secp256k1.p), b"m", r, s))
        self.assertFalse(ecdsa.verify(secp256k1, None, b"m", r, s))


class TestToyCurve(unittest.TestCase):
    def test_report_example(self):
        """Exemple chiffré du rapport : d = 7, z = 10, k = 3 -> (r, s) = (10, 14)."""
        Q = toy17.mul(7, toy17.G)
        self.assertEqual(Q, (0, 6))
        self.assertEqual(ecdsa.sign_digest(toy17, 7, 10, 3, low_s=False), (10, 14))
        self.assertTrue(ecdsa.verify_digest(toy17, Q, 10, 10, 14, require_low_s=False))
        self.assertFalse(ecdsa.verify_digest(toy17, Q, 11, 10, 14, require_low_s=False))


if __name__ == "__main__":
    unittest.main()
