"""Vecteurs Google Wycheproof (v0.9rc5) : cas limites et signatures malformées."""
import hashlib
import json
import os
import unittest

from sigcrypto import ecdsa, eddsa
from sigcrypto.weierstrass import secp256k1

VEC = os.path.join(os.path.dirname(__file__), "vectors")


def load(name):
    with open(os.path.join(VEC, name)) as f:
        return json.load(f)


def der_parse_sig(sig: bytes):
    """Décodage DER STRICT de SEQUENCE { INTEGER r, INTEGER s }. None si invalide."""
    def length(b, i):
        if i >= len(b):
            return None
        l = b[i]
        if l < 0x80:
            return l, i + 1
        nb = l & 0x7F
        if nb == 0 or nb > 2 or i + 1 + nb > len(b):
            return None
        v = int.from_bytes(b[i + 1:i + 1 + nb], "big")
        if v < 0x80 or b[i + 1] == 0:       # forme longue non minimale
            return None
        return v, i + 1 + nb

    if len(sig) < 2 or sig[0] != 0x30:
        return None
    t = length(sig, 1)
    if t is None or t[1] + t[0] != len(sig):
        return None
    i, out = t[1], []
    for _ in range(2):
        if i >= len(sig) or sig[i] != 0x02:
            return None
        t = length(sig, i + 1)
        if t is None:
            return None
        l, j = t
        if l == 0 or j + l > len(sig):
            return None
        v = sig[j:j + l]
        if v[0] & 0x80:                       # négatif
            return None
        if l > 1 and v[0] == 0 and not v[1] & 0x80:   # zéro de tête inutile
            return None
        out.append(int.from_bytes(v, "big"))
        i = j + l
    return tuple(out) if i == len(sig) else None


class TestWycheproofEd25519(unittest.TestCase):
    def test_vectors(self):
        data = load("wycheproof_ed25519.json")
        n = 0
        for g in data["testGroups"]:
            pk = bytes.fromhex(g["publicKey"]["pk"])
            for t in g["tests"]:
                got = eddsa.verify(pk, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))
                if t["result"] == "valid":
                    self.assertTrue(got, f"tcId {t['tcId']} {t['comment']}")
                elif t["result"] == "invalid":
                    self.assertFalse(got, f"tcId {t['tcId']} {t['comment']}")
                n += 1
        self.assertEqual(n, data["numberOfTests"])


class TestWycheproofEcdsa(unittest.TestCase):
    def test_vectors(self):
        data = load("wycheproof_ecdsa_secp256k1_sha256.json")
        n = 0
        for g in data["testGroups"]:
            Q = (int(g["publicKey"]["wx"], 16), int(g["publicKey"]["wy"], 16))
            for t in g["tests"]:
                msg, rs = bytes.fromhex(t["msg"]), der_parse_sig(bytes.fromhex(t["sig"]))
                # require_low_s=False : Wycheproof classe valides les signatures high-s ;
                # la règle low-s est une politique de la blockchain, testée à part.
                got = rs is not None and ecdsa.verify(secp256k1, Q, msg, *rs, require_low_s=False)
                if t["result"] == "valid":
                    self.assertTrue(got, f"tcId {t['tcId']} {t['comment']}")
                elif t["result"] == "invalid":
                    self.assertFalse(got, f"tcId {t['tcId']} {t['comment']}")
                if got:   # la politique low-s ne doit accepter que s <= n/2
                    self.assertEqual(ecdsa.verify(secp256k1, Q, msg, *rs), rs[1] <= secp256k1.n // 2)
                n += 1
        self.assertEqual(n, data["numberOfTests"])


if __name__ == "__main__":
    unittest.main()
