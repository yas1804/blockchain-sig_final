"""Interface commune des schémas de signature, utilisée par la blockchain (étape C).

Toutes les clés et signatures sont des `bytes` :
  ecdsa-secp256k1 : sk 32 octets, pk 33 octets (compressée), signature r||s 64 octets
  ed25519         : sk 32 octets (graine), pk 32 octets, signature R||S 64 octets
"""
import secrets
from abc import ABC, abstractmethod

from . import ecdsa, eddsa
from . import edwards as ed
from .weierstrass import secp256k1


class SignatureScheme(ABC):
    name: str

    @abstractmethod
    def keygen(self) -> tuple[bytes, bytes]: ...

    @abstractmethod
    def public_key(self, sk: bytes) -> bytes: ...

    @abstractmethod
    def sign(self, sk: bytes, msg: bytes) -> bytes: ...

    @abstractmethod
    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool: ...


def _check_sk(sk: bytes) -> int:
    d = int.from_bytes(sk, "big")
    if len(sk) != 32 or not 1 <= d < secp256k1.n:
        raise ValueError("clé privée secp256k1 invalide")
    return d


class EcdsaSecp256k1(SignatureScheme):
    name = "ecdsa-secp256k1"

    def keygen(self):
        sk = (secrets.randbelow(secp256k1.n - 1) + 1).to_bytes(32, "big")
        return sk, self.public_key(sk)

    def public_key(self, sk):
        return secp256k1.compress(secp256k1.mul(_check_sk(sk), secp256k1.G))

    def sign(self, sk, msg):
        r, s = ecdsa.sign(secp256k1, _check_sk(sk), msg)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, pk, msg, sig):
        if len(sig) != 64:
            return False
        try:
            Q = secp256k1.decompress(pk)
        except ValueError:
            return False
        return ecdsa.verify(secp256k1, Q, msg, int.from_bytes(sig[:32], "big"),
                            int.from_bytes(sig[32:], "big"))


class Ed25519(SignatureScheme):
    name = "ed25519"

    def keygen(self):
        return eddsa.keygen()

    def public_key(self, sk):
        return eddsa.public_key(sk)

    def sign(self, sk, msg):
        return eddsa.sign(sk, msg)

    def verify(self, pk, msg, sig):
        # Défense en profondeur : la vérification brute accepte les clés de petit ordre
        # (signature valide pour tout message). On les rejette ici.
        A = ed.decode(pk) if len(pk) == 32 else None
        if A is None or ed.is_small_order(A):
            return False
        return eddsa.verify(pk, msg, sig)


SCHEMES = {s.name: s for s in (EcdsaSecp256k1(), Ed25519())}
