"""Démo de l'étape C : une blockchain où ECDSA et EdDSA cohabitent.   python demo_chain.py"""
from dataclasses import replace

from blockchain import Block, Blockchain, Transaction, ValidationError, merkle_proof, verify_proof
from sigcrypto.scheme import SCHEMES

ECDSA, ED = "ecdsa-secp256k1", "ed25519"


def short(b: bytes) -> str:
    return b.hex()[:8]


chain = Blockchain(difficulty=3)
alice_sk, alice = SCHEMES[ECDSA].keygen()      # Alice signe en ECDSA
bob_sk, bob = SCHEMES[ED].keygen()             # Bob signe en EdDSA
print(f"Alice (ECDSA) {short(alice)}   Bob (Ed25519) {short(bob)}\n")

chain.mine_block(alice)                        # Alice mine et reçoit la récompense
chain.submit(Transaction.create(ECDSA, alice_sk, bob, 30, chain.next_nonce(alice)))
chain.mine_block(bob)                          # Bob mine : reçoit 30 + récompense
chain.submit(Transaction.create(ED, bob_sk, alice, 20, chain.next_nonce(bob)))
chain.submit(Transaction.create(ECDSA, alice_sk, bob, 10, chain.next_nonce(alice)))
chain.mine_block(alice)                        # un bloc avec les DEUX types de signatures

for b in chain.blocks:
    h = b.header
    print(f"bloc {h.index}  hash {short(b.hash)}  précédent {short(h.prev_hash)}  "
          f"merkle {short(h.merkle_root)}  nonce de minage {h.nonce}  {len(b.transactions)} tx")
print(f"\nsoldes : Alice {chain.balance_of(alice)}, Bob {chain.balance_of(bob)}")
print("chaîne valide :", chain.is_valid())

# Preuve de Merkle : montrer qu'une transaction est dans le bloc 3 avec log2(N) hashs
blk = chain.blocks[3]
leaves = [t.serialize() for t in blk.transactions]
proof = merkle_proof(leaves, 1)
print(f"\npreuve de Merkle pour la tx 1 du bloc 3 ({len(proof)} hash) :",
      verify_proof(leaves[1], proof, blk.header.merkle_root))

# Attaques
print("\n--- tentatives de fraude ---")
tx = blk.transactions[0]
try:
    chain.submit(tx)
except ValidationError as e:
    print("rejeu de la même transaction :", e)
try:
    chain.submit(replace(Transaction.create(ED, bob_sk, alice, 1, chain.next_nonce(bob)), amount=999))
except ValidationError as e:
    print("montant modifié après signature :", e)

forged = list(chain.blocks)
forged[2] = Block(forged[2].header, (replace(tx, amount=1),))
chain.blocks = forged
print("historique modifié -> chaîne valide :", chain.is_valid())
