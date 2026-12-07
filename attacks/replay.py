"""Rejeu de transaction : re-diffuser une transaction déjà signée et déjà incluse dans un
bloc. Sans un nonce de compte (champ 4 de la transaction), la signature resterait valide
et la transaction pourrait être exécutée plusieurs fois.
"""
from __future__ import annotations

from blockchain import Transaction, ValidationError
from blockchain.chain import State


def replay_succeeds_without_account_nonce(tx: Transaction, sender_balance: int) -> bool:
    """Simule un validateur SANS contrôle de nonce : vérifie seulement la signature et le
    solde, applique la transaction deux fois. `sender_balance` doit couvrir deux paiements
    (réaliste : l'expéditeur a reçu des fonds depuis, ou en avait déjà assez) ; c'est le
    nonce de compte, pas le solde, qui doit empêcher le rejeu, et ici il n'y en a pas."""
    st = State()
    st.balances[tx.sender] = sender_balance
    for _ in range(2):
        if not tx.verify_signature() or st.balances.get(tx.sender, 0) < tx.amount:
            return False
        st.balances[tx.sender] -= tx.amount
        st.balances[tx.recipient] = st.balances.get(tx.recipient, 0) + tx.amount
    return st.balances[tx.recipient] == 2 * tx.amount   # payé deux fois : la faille a marché


def replay_blocked_by_account_nonce_even_with_enough_balance(tx: Transaction, sender_balance: int) -> bool:
    """Même solde confortable, mais avec blockchain.chain.State.apply_tx (contrôle de
    nonce réel) : le rejeu échoue malgré un solde suffisant pour les deux paiements."""
    st = State()
    st.balances[tx.sender] = sender_balance
    st.apply_tx(tx)
    try:
        st.apply_tx(tx)
        return False
    except ValidationError:
        return True


def replay_blocked_with_account_nonce(tx: Transaction) -> bool:
    """Scénario minimal (solde pile suffisant pour une transaction), via l'implémentation
    réelle de blockchain.chain.State.apply_tx."""
    st = State()
    st.balances[tx.sender] = tx.amount
    st.apply_tx(tx)
    try:
        st.apply_tx(tx)
        return False
    except ValidationError:
        return True
