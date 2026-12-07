import json
import unittest
from dataclasses import replace

from blockchain import (Block, Blockchain, Transaction, ValidationError, merkle_proof, merkle_root,
                        verify_proof)
from blockchain.chain import BLOCK_REWARD, MAX_FUTURE_DRIFT, State, make_genesis, validate_chain
from sigcrypto import edwards as ed
from sigcrypto.scheme import SCHEMES
from sigcrypto.weierstrass import secp256k1

T0 = 1_700_000_000
ECDSA, ED = "ecdsa-secp256k1", "ed25519"


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        self.t += 10
        return self.t


def keys(scheme):
    return SCHEMES[scheme].keygen()


class TestMerkle(unittest.TestCase):
    def test_root_depends_on_content_and_order(self):
        a, b, c = b"a", b"b", b"c"
        self.assertEqual(merkle_root([a, b, c]), merkle_root([a, b, c]))
        self.assertNotEqual(merkle_root([a, b, c]), merkle_root([a, c, b]))
        self.assertNotEqual(merkle_root([a, b, c]), merkle_root([a, b, b]))

    def test_no_duplicate_ambiguity(self):          # CVE-2012-2459
        self.assertNotEqual(merkle_root([b"a", b"b", b"c"]), merkle_root([b"a", b"b", b"c", b"c"]))

    def test_proofs_for_every_leaf(self):
        for n in range(1, 18):
            leaves = [bytes([i]) * 3 for i in range(n)]
            root = merkle_root(leaves)
            for i in range(n):
                proof = merkle_proof(leaves, i)
                self.assertTrue(verify_proof(leaves[i], proof, root), (n, i))
                self.assertLessEqual(len(proof), (n - 1).bit_length())   # <= ceil(log2 N)
                self.assertFalse(verify_proof(b"autre", proof, root))

    def test_empty_and_bad_index(self):
        self.assertEqual(len(merkle_root([])), 32)
        with self.assertRaises(IndexError):
            merkle_proof([b"a"], 1)


class TestTransaction(unittest.TestCase):
    def setUp(self):
        self.recipient = keys(ED)[1]

    def test_sign_verify_both_schemes(self):
        for scheme in (ECDSA, ED):
            sk, pk = keys(scheme)
            tx = Transaction.create(scheme, sk, self.recipient, 5, 1)
            self.assertEqual(tx.sender, pk)
            self.assertTrue(tx.verify_signature())

    def test_every_signed_field_is_protected(self):
        for scheme in (ECDSA, ED):
            sk, _ = keys(scheme)
            tx = Transaction.create(scheme, sk, self.recipient, 5, 1)
            for changed in (replace(tx, amount=6), replace(tx, nonce=2),
                            replace(tx, recipient=keys(ED)[1])):
                self.assertFalse(changed.verify_signature())
            other = ED if scheme == ECDSA else ECDSA
            with self.assertRaises(ValidationError):       # type de schéma changé après coup
                replace(tx, scheme=other).verify_signature()

    def test_scheme_is_part_of_signed_message(self):
        sk, _ = keys(ED)
        tx = Transaction.create(ED, sk, self.recipient, 5, 1)
        self.assertNotEqual(tx.signing_bytes(), replace(tx, scheme=ECDSA).signing_bytes())

    def test_format_checks(self):
        sk, _ = keys(ED)
        for bad in (dict(amount=0), dict(amount=-3), dict(nonce=0), dict(amount=2**63)):
            kw = dict(recipient=self.recipient, amount=1, nonce=1)
            kw.update(bad)
            with self.assertRaises(ValidationError):
                Transaction.create(ED, sk, **kw)
        with self.assertRaises(ValidationError):
            Transaction.create("rsa", sk, self.recipient, 1, 1)

    def test_ecdsa_high_s_rejected_so_txid_not_malleable(self):
        sk, _ = keys(ECDSA)
        tx = Transaction.create(ECDSA, sk, self.recipient, 5, 1)
        r, s = tx.signature[:32], int.from_bytes(tx.signature[32:], "big")
        mall = replace(tx, signature=r + (secp256k1.n - s).to_bytes(32, "big"))
        self.assertFalse(mall.verify_signature())
        self.assertNotEqual(mall.txid(), tx.txid())

    def test_ed25519_S_plus_L_rejected(self):
        sk, _ = keys(ED)
        tx = Transaction.create(ED, sk, self.recipient, 5, 1)
        S = int.from_bytes(tx.signature[32:], "little") + ed.L
        mall = replace(tx, signature=tx.signature[:32] + S.to_bytes(32, "little"))
        self.assertFalse(mall.verify_signature())

    def test_json_roundtrip(self):
        sk, _ = keys(ED)
        tx = Transaction.create(ED, sk, self.recipient, 5, 1)
        self.assertEqual(Transaction.from_dict(json.loads(json.dumps(tx.to_dict()))), tx)


class TestChain(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.chain = Blockchain(difficulty=2, clock=self.clock)
        self.alice_sk, self.alice = keys(ECDSA)
        self.bob_sk, self.bob = keys(ED)
        self.chain.mine_block(self.alice)                  # Alice reçoit la récompense

    def pay(self, scheme, sk, to, amount, nonce=None):
        pk = SCHEMES[scheme].public_key(sk)
        return Transaction.create(scheme, sk, to, amount, nonce or self.chain.next_nonce(pk))

    def test_genesis_and_mining(self):
        g = self.chain.blocks[0]
        self.assertEqual(g, make_genesis(2))
        b = self.chain.blocks[1]
        self.assertTrue(b.hash.hex().startswith("00"))
        self.assertEqual(b.header.prev_hash, g.hash)
        self.assertEqual(self.chain.balance_of(self.alice), BLOCK_REWARD)
        self.assertTrue(self.chain.is_valid())

    def test_both_schemes_in_one_block(self):
        self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 30))
        self.chain.mine_block(self.bob)                    # Bob (Ed25519) reçoit 30 + 50
        self.chain.submit(self.pay(ED, self.bob_sk, self.alice, 20))
        self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 10))
        block = self.chain.mine_block(self.alice)
        self.assertEqual({tx.scheme for tx in block.transactions}, {ECDSA, ED})
        self.assertEqual(self.chain.balance_of(self.alice), 50 - 30 + 20 - 10 + 50)
        self.assertEqual(self.chain.balance_of(self.bob), 30 + 50 - 20 + 10)
        self.assertTrue(self.chain.is_valid())

    def test_replay_rejected(self):
        tx = self.pay(ECDSA, self.alice_sk, self.bob, 10)
        self.chain.submit(tx)
        with self.assertRaises(ValidationError):           # même tx dans le mempool
            self.chain.submit(tx)
        self.chain.mine_block(self.alice)
        with self.assertRaises(ValidationError):           # re-diffusée après inclusion
            self.chain.submit(tx)
        block = self.chain.tip                             # et directement dans un bloc
        forged = Block(replace(block.header, index=block.header.index + 1, prev_hash=block.hash),
                       (tx,))
        with self.assertRaises(ValidationError):
            self.chain.add_block(forged)

    def test_invalid_transactions_rejected(self):
        with self.assertRaises(ValidationError):
            self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 51))          # solde
        with self.assertRaises(ValidationError):
            self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 1, nonce=5))  # trou de nonce
        with self.assertRaises(ValidationError):
            self.chain.submit(self.pay(ED, self.bob_sk, self.alice, 1))              # Bob sans fonds
        tx = self.pay(ECDSA, self.alice_sk, self.bob, 1)
        with self.assertRaises(ValidationError):
            self.chain.submit(replace(tx, amount=2))                                 # signature

    def test_tampering_detected(self):
        self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 30))
        self.chain.mine_block(self.alice)
        self.chain.mine_block(self.alice)
        now = int(self.clock())
        good = list(self.chain.blocks)                      # genèse, B1, B2 (avec tx), B3
        validate_chain(good, 2, now)                        # contrôle : la chaîne saine passe
        from blockchain.block import mine_header

        def remine(block):                                  # attaquant qui refait PoW et Merkle
            hdr = replace(block.header, merkle_root=block.compute_merkle_root())
            return Block(mine_header(hdr), block.transactions)

        def must_fail(mutate, index=2):
            blocks = list(good)
            blocks[index] = mutate(blocks[index])
            with self.assertRaises(ValidationError):
                validate_chain(blocks, 2, now)

        tx = good[2].transactions[0]
        must_fail(lambda b: Block(b.header, (replace(tx, amount=31),)))              # Merkle
        must_fail(lambda b: Block(b.header, ()))                                     # tx retirée
        must_fail(lambda b: Block(replace(b.header, timestamp=b.header.timestamp + 1), b.transactions))
        must_fail(lambda b: remine(Block(b.header, (replace(tx, amount=31),))))      # signature
        must_fail(lambda b: remine(Block(b.header, ())))                             # chaînage du bloc 3
        must_fail(lambda b: remine(Block(replace(b.header, prev_hash=bytes(32)), b.transactions)))
        must_fail(lambda b: make_genesis(3), index=0)                                # autre genèse

        # Mutations du DERNIER bloc : aucun bloc suivant ne peut casser le chaînage, donc seul
        # le contrôle visé peut les détecter (chaque ligne teste une règle précise).
        last = 3
        must_fail(lambda b: Block(replace(b.header, nonce=b.header.nonce + 1), b.transactions), last)  # PoW
        must_fail(lambda b: remine(Block(replace(b.header, difficulty=0), b.transactions)), last)
        must_fail(lambda b: remine(Block(replace(b.header, timestamp=now + MAX_FUTURE_DRIFT + 1),
                                         b.transactions)), last)
        must_fail(lambda b: remine(Block(replace(b.header, timestamp=good[2].header.timestamp - 1),
                                         b.transactions)), last)
        must_fail(lambda b: remine(Block(replace(b.header, miner=b"x"), b.transactions)), last)
        must_fail(lambda b: remine(Block(replace(b.header, index=b.header.index + 1), b.transactions)), last)

    def test_duplicate_tx_in_block_rejected(self):
        tx = self.pay(ECDSA, self.alice_sk, self.bob, 10)
        from blockchain.block import mine_header
        from blockchain.merkle import merkle_root as mr
        txs = (tx, tx)
        hdr = replace(self.chain.tip.header, index=2, prev_hash=self.chain.tip.hash,
                      merkle_root=mr([t.serialize() for t in txs]))
        with self.assertRaises(ValidationError):
            self.chain.add_block(Block(mine_header(hdr), txs))

    def test_mempool_cleanup_and_chained_nonces(self):
        for amount in (5, 6, 7):                            # nonces 1, 2, 3 dans le mempool
            self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, amount))
        self.assertEqual(self.chain.next_nonce(self.alice), 4)
        block = self.chain.mine_block(self.alice)
        self.assertEqual([t.nonce for t in block.transactions], [1, 2, 3])
        self.assertEqual(self.chain.mempool, [])

    def test_json_roundtrip_and_refuses_corrupted(self):
        self.chain.submit(self.pay(ECDSA, self.alice_sk, self.bob, 30))
        self.chain.mine_block(self.alice)
        text = self.chain.to_json()
        again = Blockchain.from_json(text, clock=self.clock)
        self.assertEqual(again.blocks, self.chain.blocks)
        self.assertEqual(again.state.balances, self.chain.state.balances)
        d = json.loads(text)
        d["blocks"][2]["transactions"][0]["amount"] = 31
        with self.assertRaises(ValidationError):
            Blockchain.from_json(json.dumps(d), clock=self.clock)


if __name__ == "__main__":
    unittest.main()
