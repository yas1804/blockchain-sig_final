"""Ed25519 : courbe d'Edwards tordue -x^2 + y^2 = 1 + d*x^2*y^2 sur F_p, p = 2^255 - 19.

Coordonnées étendues (X, Y, Z, T) avec x = X/Z, y = Y/Z, T = X*Y/Z.
La formule d'addition (RFC 8032, 5.1.4) est unifiée ET complète : elle sert aussi
au doublement et n'a aucun cas particulier (neutre, opposés...). On l'utilise telle
quelle partout.
"""
from .field import inv_mod, pow_mod

FIELD_P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493      # ordre du point de base
COFACTOR = 8
D = (-121665 * inv_mod(121666, FIELD_P)) % FIELD_P
SQRT_M1 = pow_mod(2, (FIELD_P - 1) // 4, FIELD_P)           # racine carrée de -1

NEUTRAL = (0, 1, 1, 0)


def from_affine(x, y):
    return (x % FIELD_P, y % FIELD_P, 1, x * y % FIELD_P)


def to_affine(Pt):
    X, Y, Z, _ = Pt
    zi = inv_mod(Z, FIELD_P)
    return (X * zi % FIELD_P, Y * zi % FIELD_P)


def add(P1, P2):
    p = FIELD_P
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * 2 * D * T2 % p
    Dd = Z1 * 2 * Z2 % p
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def neg(Pt):
    X, Y, Z, T = Pt
    return ((-X) % FIELD_P, Y, Z, (-T) % FIELD_P)


def mul(k: int, Pt):
    """Double-and-add avec la formule complète. PAS en temps constant (pédagogique)."""
    if k < 0:
        return mul(-k, neg(Pt))
    R = NEUTRAL
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == "1":
            R = add(R, Pt)
    return R


def equal(P1, P2) -> bool:
    return (P1[0] * P2[2] - P2[0] * P1[2]) % FIELD_P == 0 and \
           (P1[1] * P2[2] - P2[1] * P1[2]) % FIELD_P == 0


def is_on_curve(Pt) -> bool:
    x, y = to_affine(Pt)
    p = FIELD_P
    return (-x * x + y * y - 1 - D * x * x * y * y) % p == 0


def is_small_order(Pt) -> bool:
    """Vrai si 8*P = neutre (P est dans le petit sous-groupe de torsion)."""
    return equal(mul(COFACTOR, Pt), NEUTRAL)


def recover_x(y: int, sign: int):
    """x tel que (x, y) soit sur la courbe, de parité `sign`, ou None."""
    p = FIELD_P
    if y >= p:
        return None
    x2 = (y * y - 1) * inv_mod(D * y * y + 1, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow_mod(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def encode(Pt) -> bytes:
    """y sur 255 bits en little-endian ; le bit 255 porte la parité de x."""
    x, y = to_affine(Pt)
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode(data: bytes):
    """Décode un point ; renvoie None si l'encodage est invalide ou hors courbe."""
    if len(data) != 32:
        return None
    v = int.from_bytes(data, "little")
    y, sign = v & ((1 << 255) - 1), v >> 255
    x = recover_x(y, sign)
    return None if x is None else from_affine(x, y)


_BY = 4 * inv_mod(5, FIELD_P) % FIELD_P
B = from_affine(recover_x(_BY, 0), _BY)
