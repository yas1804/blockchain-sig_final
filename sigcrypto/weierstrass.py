"""Courbes de Weierstrass y^2 = x^3 + a*x + b sur F_p, en coordonnées affines.

Un point est un couple (x, y) ; le point à l'infini (neutre) est None.
Contient secp256k1 (ECDSA du projet), P-256 (uniquement pour valider RFC 6979)
et une courbe jouet de 17 éléments pour les exemples du rapport.
"""
from .field import inv_mod, pow_mod, sqrt_mod

INF = None


class WeierstrassCurve:
    def __init__(self, name, p, a, b, G, n, h=1):
        self.name, self.p, self.a, self.b = name, p, a % p, b % p
        self.G, self.n, self.h = G, n, h

    def is_on_curve(self, P) -> bool:
        if P is INF:
            return True
        x, y = P
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, P):
        return INF if P is INF else (P[0], (-P[1]) % self.p)

    def add(self, P, Q):
        """Corde et tangente, avec les cas particuliers (neutre, opposés, doublement)."""
        if P is INF:
            return Q
        if Q is INF:
            return P
        (x1, y1), (x2, y2) = P, Q
        p = self.p
        if x1 == x2:
            if (y1 + y2) % p == 0:          # P = -Q (ou point d'ordre 2)
                return INF
            lam = (3 * x1 * x1 + self.a) * inv_mod(2 * y1, p) % p
        else:
            lam = (y2 - y1) * inv_mod(x2 - x1, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul_affine(self, k: int, P):
        """Double-and-add en affine : une inversion modulaire PAR addition (référence, lent)."""
        if k < 0:
            return self.mul_affine(-k, self.neg(P))
        R = INF
        for bit in bin(k)[2:]:
            R = self.add(R, R)
            if bit == "1":
                R = self.add(R, P)
        return R

    # --- coordonnées jacobiennes (X, Y, Z) : x = X/Z^2, y = Y/Z^3 ; infini = Z = 0 ---
    # Pas d'inversion dans la boucle : une seule, à la conversion finale.
    def to_jac(self, P):
        return (1, 1, 0) if P is INF else (P[0], P[1], 1)

    def from_jac(self, J):
        X, Y, Z = J
        if Z == 0:
            return INF
        zi = inv_mod(Z, self.p)
        zi2 = zi * zi % self.p
        return (X * zi2 % self.p, Y * zi2 * zi % self.p)

    def jac_double(self, J):
        X, Y, Z = J
        p = self.p
        if Z == 0 or Y == 0:
            return (1, 1, 0)
        YY = Y * Y % p
        S = 4 * X * YY % p
        M = (3 * X * X + self.a * pow_mod(Z, 4, p)) % p
        X3 = (M * M - 2 * S) % p
        Y3 = (M * (S - X3) - 8 * YY * YY) % p
        return (X3, Y3, 2 * Y * Z % p)

    def jac_add(self, J1, J2):
        X1, Y1, Z1 = J1
        X2, Y2, Z2 = J2
        p = self.p
        if Z1 == 0:
            return J2
        if Z2 == 0:
            return J1
        Z1Z1, Z2Z2 = Z1 * Z1 % p, Z2 * Z2 % p
        U1, U2 = X1 * Z2Z2 % p, X2 * Z1Z1 % p
        S1, S2 = Y1 * Z2 * Z2Z2 % p, Y2 * Z1 * Z1Z1 % p
        if U1 == U2:
            return self.jac_double(J1) if S1 == S2 else (1, 1, 0)
        H, r = (U2 - U1) % p, (S2 - S1) % p
        HH = H * H % p
        HHH = H * HH % p
        V = U1 * HH % p
        X3 = (r * r - HHH - 2 * V) % p
        Y3 = (r * (V - X3) - S1 * HHH) % p
        return (X3, Y3, H * Z1 * Z2 % p)

    def mul(self, k: int, P):
        """Double-and-add en jacobien. PAS en temps constant (pédagogique)."""
        if k < 0:
            return self.mul(-k, self.neg(P))
        Q, R = self.to_jac(P), (1, 1, 0)
        for bit in bin(k)[2:]:
            R = self.jac_double(R)
            if bit == "1":
                R = self.jac_add(R, Q)
        return self.from_jac(R)

    def mul_add(self, k1: int, P1, k2: int, P2):
        """k1*P1 + k2*P2 (astuce de Shamir : un seul passage de doublements). Sert à ECDSA."""
        k1, k2 = k1 % self.n, k2 % self.n
        J1, J2 = self.to_jac(P1), self.to_jac(P2)
        J12 = self.jac_add(J1, J2)
        R = (1, 1, 0)
        for i in range(max(k1.bit_length(), k2.bit_length()) - 1, -1, -1):
            R = self.jac_double(R)
            b1, b2 = (k1 >> i) & 1, (k2 >> i) & 1
            if b1 and b2:
                R = self.jac_add(R, J12)
            elif b1:
                R = self.jac_add(R, J1)
            elif b2:
                R = self.jac_add(R, J2)
        return self.from_jac(R)

    # --- encodage SEC 1 compressé (33 octets) ---
    def compress(self, P) -> bytes:
        if P is INF:
            raise ValueError("le point à l'infini n'a pas d'encodage compressé")
        return bytes([2 + (P[1] & 1)]) + P[0].to_bytes(32, "big")

    def decompress(self, data: bytes):
        if len(data) != 33 or data[0] not in (2, 3):
            raise ValueError("encodage invalide")
        x = int.from_bytes(data[1:], "big")
        if x >= self.p:
            raise ValueError("coordonnée hors du corps")
        y = sqrt_mod(x * x * x + self.a * x + self.b, self.p)
        if (y & 1) != (data[0] & 1):
            y = self.p - y
        return (x, y)


secp256k1 = WeierstrassCurve(
    "secp256k1",
    p=2**256 - 2**32 - 977,
    a=0,
    b=7,
    G=(
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    ),
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

# NIST P-256 : sert seulement à reproduire les vecteurs officiels de la RFC 6979 (A.2.5).
P256 = WeierstrassCurve(
    "P-256",
    p=2**256 - 2**224 + 2**192 + 2**96 - 1,
    a=-3,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=(
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)

# Courbe jouet du rapport : y^2 = x^3 + 2x + 2 mod 17, G = (5, 1), n = 19.
toy17 = WeierstrassCurve("toy17", p=17, a=2, b=2, G=(5, 1), n=19)
