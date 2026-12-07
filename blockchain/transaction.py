"""Transaction à six champs (cf. synthèse, section 1).

  1 expéditeur  : clé publique (identité, pas de nom)
  2 destinataire: clé publique du bénéficiaire
  3 montant     : entier > 0
  4 nonce de compte : compteur propre à l'expéditeur (1, 2, 3, ...) -> anti-rejeu
  5 type de schéma  : "ecdsa-secp256k1" ou "ed25519"
  6 signature   : sur les champs 1 à 5

La signature couvre le type de schéma (champ 5) : on ne peut pas le changer après coup.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace

from sigcrypto.scheme import SCHEMES

from .errors import ValidationError

DOMAIN = b"BCSIG-TX-v1"
MAX_INT = 2**63 - 1
PK_LEN = {"ecdsa-secp256k1": 33, "ed25519": 32}
SIG_LEN = 64


def _lp(b: bytes) -> bytes:
    """Préfixe de longueur (2 octets) : l'encodage est non ambigu."""
    return len(b).to_bytes(2, "big") + b


@dataclass(frozen=True)
class Transaction:
    sender: bytes
    recipient: bytes
    amount: int
    nonce: int
    scheme: str
    signature: bytes = b""

    # ---------- encodage ----------
    def signing_bytes(self) -> bytes:
        """Message signé = champs 1 à 5, avec séparation de domaine."""
        return (DOMAIN + _lp(self.scheme.encode()) + _lp(self.sender) + _lp(self.recipient)
                + self.amount.to_bytes(8, "big") + self.nonce.to_bytes(8, "big"))

    def serialize(self) -> bytes:
        """Transaction complète (feuille de Merkle) : message signé + signature."""
        return self.signing_bytes() + _lp(self.signature)

    def txid(self) -> bytes:
        """Identifiant = H(transaction complète). Inclut la signature : si elle était
        malléable, l'identifiant le serait aussi (d'où low-s et S < L)."""
        return hashlib.sha256(self.serialize()).digest()

    # ---------- validation ----------
    def check_format(self, require_signature: bool = True) -> None:
        if self.scheme not in SCHEMES:
            raise ValidationError(f"schéma inconnu : {self.scheme!r}")
        if len(self.sender) != PK_LEN[self.scheme]:
            raise ValidationError("longueur de clé de l'expéditeur incompatible avec le schéma")
        if len(self.recipient) not in set(PK_LEN.values()):
            raise ValidationError("destinataire invalide")
        for name, v in (("montant", self.amount), ("nonce", self.nonce)):
            if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= MAX_INT:
                raise ValidationError(f"{name} hors de [1, 2^63-1]")
        if require_signature and len(self.signature) != SIG_LEN:
            raise ValidationError("signature absente ou de mauvaise taille")

    def verify_signature(self) -> bool:
        self.check_format()
        return SCHEMES[self.scheme].verify(self.sender, self.signing_bytes(), self.signature)

    # ---------- construction ----------
    @classmethod
    def create(cls, scheme: str, sk: bytes, recipient: bytes, amount: int, nonce: int) -> "Transaction":
        """Crée et signe une transaction depuis la clé privée `sk`."""
        if scheme not in SCHEMES:
            raise ValidationError(f"schéma inconnu : {scheme!r}")
        s = SCHEMES[scheme]
        tx = cls(s.public_key(sk), recipient, amount, nonce, scheme)
        tx.check_format(require_signature=False)
        return replace(tx, signature=s.sign(sk, tx.signing_bytes()))

    # ---------- JSON ----------
    def to_dict(self) -> dict:
        return {"sender": self.sender.hex(), "recipient": self.recipient.hex(),
                "amount": self.amount, "nonce": self.nonce, "scheme": self.scheme,
                "signature": self.signature.hex()}

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(bytes.fromhex(d["sender"]), bytes.fromhex(d["recipient"]), d["amount"],
                   d["nonce"], d["scheme"], bytes.fromhex(d["signature"]))
