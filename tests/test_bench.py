"""Test de fumée de l'étape E : les benchmarks tournent et produisent des résultats cohérents."""
import tempfile
import os
import unittest

from bench import benchmarks


class TestBench(unittest.TestCase):
    def test_quick_run(self):
        res = benchmarks.run(quick=True)
        names = {(r["scheme"], r["impl"], r["op"]) for r in res["operations"]}
        for s in benchmarks.NAMES:
            for op in ("keygen", "sign", "verify"):
                self.assertIn((s, "from scratch", op), names)
        for r in res["operations"]:
            self.assertGreater(r["median_ms"], 0)
        sizes = {r["scheme"]: r for r in res["sizes"] if "signature" in r}
        self.assertEqual(sizes["ecdsa-secp256k1"]["signature"], 64)
        self.assertEqual(sizes["ed25519"]["signature"], 64)
        self.assertEqual(sizes["ecdsa-secp256k1"]["public_key"], 33)
        self.assertEqual(sizes["ed25519"]["public_key"], 32)
        self.assertEqual({r["mix"] for r in res["blocks"]}, {"100 % ECDSA", "100 % Ed25519", "50/50"})

    def test_outputs_written(self):
        with tempfile.TemporaryDirectory() as d:
            benchmarks.main(["--quick", "--out", os.path.join(d, "r")])
            for f in ("r.json", "RESULTS.md", "r_operations.csv", "r_blocks.csv"):
                self.assertTrue(os.path.exists(os.path.join(d, f)), f)


if __name__ == "__main__":
    unittest.main()
