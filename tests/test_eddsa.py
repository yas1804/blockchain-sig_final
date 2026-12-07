import unittest

from sigcrypto import eddsa
from sigcrypto import edwards as ed

# (graine, clé publique, message, signature) : RFC 8032, section 7.1.
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"),
]


class TestRfc8032(unittest.TestCase):
    def test_vectors(self):
        for seed, pk, msg, sig in RFC8032:
            seed, pk, msg, sig = map(bytes.fromhex, (seed, pk, msg, sig))
            self.assertEqual(eddsa.public_key(seed), pk)
            self.assertEqual(eddsa.sign(seed, msg), sig)
            self.assertTrue(eddsa.verify(pk, msg, sig))
            self.assertTrue(eddsa.verify(pk, msg, sig, cofactored=False))

    def test_rfc8032_all_five_vectors(self):
        """Tests 1, 2, 3 et 1024 (fichier de vecteurs) + SHA(abc) (déjà dans RFC8032)."""
        import os
        path = os.path.join(os.path.dirname(__file__), "vectors", "rfc8032_ed25519.txt")
        lines = [l for l in open(path).read().splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(lines), 4)
        for l in lines:
            skpk, pk, msg, sm, _ = l.split(":")
            seed, pk, msg = bytes.fromhex(skpk[:64]), bytes.fromhex(pk), bytes.fromhex(msg)
            sig = bytes.fromhex(sm)[:64]
            self.assertEqual(eddsa.public_key(seed), pk)
            self.assertEqual(eddsa.sign(seed, msg), sig)
            self.assertTrue(eddsa.verify(pk, msg, sig))
        self.assertEqual(len(msg), 1023)          # TEST 1024 : message de 1023 octets

    def test_tampering_rejected(self):
        seed, pk, msg, sig = map(bytes.fromhex, RFC8032[1])
        self.assertFalse(eddsa.verify(pk, msg + b"\x00", sig))
        bad = bytearray(sig); bad[0] ^= 1
        self.assertFalse(eddsa.verify(pk, msg, bytes(bad)))
        bad = bytearray(sig); bad[40] ^= 1
        self.assertFalse(eddsa.verify(pk, msg, bytes(bad)))
        self.assertFalse(eddsa.verify(pk, msg, sig[:63]))

    def test_malleable_s_plus_l_rejected(self):
        seed, pk, msg, sig = map(bytes.fromhex, RFC8032[0])
        S = int.from_bytes(sig[32:], "little")
        forged = sig[:32] + (S + ed.L).to_bytes(32, "little")
        self.assertFalse(eddsa.verify(pk, msg, forged))

    def test_deterministic_nonce(self):
        seed, _ = eddsa.keygen()
        self.assertEqual(eddsa.sign(seed, b"m"), eddsa.sign(seed, b"m"))
        self.assertNotEqual(eddsa.sign(seed, b"m")[:32], eddsa.sign(seed, b"n")[:32])

    def test_clamp(self):
        a, _ = eddsa.expand_seed(bytes(32))
        self.assertEqual(a % 8, 0)
        self.assertTrue(2**254 <= a < 2**255)

    def test_small_order_public_key_is_accepted_by_raw_verify(self):
        # Piège connu : avec A = neutre (petit ordre) et R = neutre, S = 0, la signature
        # vérifie pour N'IMPORTE quel message. La vérification brute l'accepte donc ;
        # c'est à la blockchain (étape C) de rejeter les clés publiques de petit ordre.
        pk = ed.encode(ed.NEUTRAL)
        sig = ed.encode(ed.NEUTRAL) + bytes(32)
        self.assertTrue(eddsa.verify(pk, b"anything", sig))
        self.assertTrue(ed.is_small_order(ed.decode(pk)))

if __name__ == "__main__":
    unittest.main()
