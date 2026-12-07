"""EdDSA Ed25519 (RFC 8032, section 5.1) : clés, signature, vérification."""
import hashlib
import secrets

from . import edwards as ed


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _h_mod_l(data: bytes) -> int:
    return int.from_bytes(_sha512(data), "little") % ed.L


def clamp(first_half: bytes) -> int:
    """Bits 0-2 et 255 à 0, bit 254 à 1 : le scalaire est un multiple de 8."""
    a = bytearray(first_half)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def expand_seed(seed: bytes):
    """Renvoie (scalaire secret a, préfixe de nonce) à partir de la graine de 32 octets."""
    if len(seed) != 32:
        raise ValueError("la graine doit faire 32 octets")
    h = _sha512(seed)
    return clamp(h[:32]), h[32:]


def keygen():
    seed = secrets.token_bytes(32)
    return seed, public_key(seed)


def public_key(seed: bytes) -> bytes:
    a, _ = expand_seed(seed)
    return ed.encode(ed.mul(a, ed.B))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = expand_seed(seed)
    A = ed.encode(ed.mul(a, ed.B))
    r = _h_mod_l(prefix + msg)                  # nonce déterministe
    R = ed.encode(ed.mul(r, ed.B))
    h = _h_mod_l(R + A + msg)
    S = (r + h * a) % ed.L
    return R + S.to_bytes(32, "little")


def verify(pk: bytes, msg: bytes, sig: bytes, cofactored: bool = True) -> bool:
    """Vérifie [8][S]B = [8]R + [8][h]A (cofactored) ou [S]B = R + [h]A (sinon).

    ATTENTION : les deux variantes sont permises par la RFC 8032 mais ne sont pas
    équivalentes sur les clés/signatures à composante de torsion (OpenSSL est
    cofactorless). Tous les nœuds d'un réseau doivent utiliser la même règle."""
    if len(pk) != 32 or len(sig) != 64:
        return False
    A = ed.decode(pk)
    R = ed.decode(sig[:32])
    if A is None or R is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= ed.L:                                # exclut l'encodage malléable S + L
        return False
    h = _h_mod_l(sig[:32] + pk + msg)
    left = ed.mul(S, ed.B)
    right = ed.add(R, ed.mul(h, A))
    if cofactored:
        left, right = ed.mul(ed.COFACTOR, left), ed.mul(ed.COFACTOR, right)
    return ed.equal(left, right)
