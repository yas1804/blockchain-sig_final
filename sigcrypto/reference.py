"""Implémentations de référence (bibliothèque `cryptography`) pour comparer avec le from scratch."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from .scheme import SignatureScheme

_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


class ReferenceEcdsaSecp256k1(SignatureScheme):
    name = "ecdsa-secp256k1-ref"

    def keygen(self):
        priv = ec.generate_private_key(ec.SECP256K1())
        sk = priv.private_numbers().private_value.to_bytes(32, "big")
        return sk, self.public_key(sk)

    def public_key(self, sk):
        priv = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256K1())
        return priv.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)

    def sign(self, sk, msg):
        priv = ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256K1())
        r, s = utils.decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, pk, msg, sig):
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pk)
            der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"),
                                             int.from_bytes(sig[32:], "big"))
            pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except (InvalidSignature, ValueError):
            return False


class ReferenceEd25519(SignatureScheme):
    name = "ed25519-ref"

    def keygen(self):
        priv = ed25519.Ed25519PrivateKey.generate()
        sk = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        return sk, self.public_key(sk)

    def public_key(self, sk):
        return ed25519.Ed25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(*_RAW)

    def sign(self, sk, msg):
        return ed25519.Ed25519PrivateKey.from_private_bytes(sk).sign(msg)

    def verify(self, pk, msg, sig):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False
