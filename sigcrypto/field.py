"""Arithmétique modulaire sur F_p (étape B).

Briques utilisées par les deux courbes : Euclide étendu, inverse modulaire,
Legendre, racine carrée (Tonelli-Shanks) et test de primalité de Miller-Rabin.
"""


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Euclide étendu : renvoie (g, x, y) avec a*x + b*y = g = pgcd(a, b)."""
    x0, y0, x1, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def inv_mod(a: int, m: int) -> int:
    """Inverse de a modulo m (Bézout). Lève ZeroDivisionError si a n'est pas inversible."""
    a %= m
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ZeroDivisionError("élément non inversible modulo m")
    return x % m


def pow_mod(base: int, exp: int, m: int) -> int:
    """Exponentiation modulaire (square-and-multiply, de gauche à droite). exp >= 0."""
    if exp < 0:
        raise ValueError("exposant négatif : utiliser inv_mod")
    result, base = 1 % m, base % m
    for bit in bin(exp)[2:]:
        result = result * result % m
        if bit == "1":
            result = result * base % m
    return result


class Barrett:
    """Réduction de Barrett : x mod m sans division par m, pour 0 <= x < m^2.

    mu = floor(4^k / m) avec k = bit_length(m) ; q = (x * mu) >> 2k estime x // m
    à 2 près par défaut, donc au plus 2 soustractions de correction.
    """

    def __init__(self, m: int):
        if m < 2:
            raise ValueError("module invalide")
        self.m, self.k = m, m.bit_length()
        self.mu = (1 << (2 * self.k)) // m

    def reduce(self, x: int) -> int:
        if not 0 <= x < self.m * self.m:
            raise ValueError("x hors de [0, m^2)")
        q = (x * self.mu) >> (2 * self.k)
        r = x - q * self.m
        while r >= self.m:
            r -= self.m
        return r

    def mul(self, a: int, b: int) -> int:
        return self.reduce(a * b)


class Montgomery:
    """Arithmétique de Montgomery pour m impair : représentation aR mod m, R = 2^k > m."""

    def __init__(self, m: int):
        if m < 3 or m % 2 == 0:
            raise ValueError("le module doit être impair")
        self.m, self.k = m, m.bit_length()
        self.R = 1 << self.k
        self.mask = self.R - 1
        self.m_inv_neg = (-inv_mod(m, self.R)) % self.R       # -m^{-1} mod R
        self.R2 = self.R * self.R % m
        self.one = self.R % m                                  # 1 en représentation de Montgomery

    def redc(self, T: int) -> int:
        """REDC : T * R^{-1} mod m pour 0 <= T < m*R, avec des décalages au lieu de divisions."""
        u = (T & self.mask) * self.m_inv_neg & self.mask
        t = (T + u * self.m) >> self.k
        return t - self.m if t >= self.m else t

    def to_mont(self, a: int) -> int:
        return self.redc((a % self.m) * self.R2)

    def from_mont(self, a: int) -> int:
        return self.redc(a)

    def mul(self, a: int, b: int) -> int:
        """Produit de deux éléments en représentation de Montgomery."""
        return self.redc(a * b)

    def pow(self, a: int, e: int) -> int:
        """a^e mod m (a et résultat en représentation normale)."""
        r, x = self.one, self.to_mont(a)
        for bit in bin(e)[2:]:
            r = self.mul(r, r)
            if bit == "1":
                r = self.mul(r, x)
        return self.from_mont(r)


def legendre(a: int, p: int) -> int:
    """Symbole de Legendre (a|p) pour p premier impair : 1, -1 ou 0."""
    r = pow_mod(a % p, (p - 1) // 2, p)
    return -1 if r == p - 1 else r


def sqrt_mod(a: int, p: int) -> int:
    """Une racine carrée de a modulo le premier impair p (Tonelli-Shanks)."""
    a %= p
    if a == 0:
        return 0
    if legendre(a, p) != 1:
        raise ValueError("pas un résidu quadratique")
    if p % 4 == 3:
        return pow_mod(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while legendre(z, p) != -1:
        z += 1
    m, c, t, r = s, pow_mod(z, q, p), pow_mod(a, q, p), pow_mod(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow_mod(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_prime(n: int) -> bool:
    """Miller-Rabin avec les 12 premiers premiers comme bases.

    Déterministe pour n < 3,18·10^23 (318665857834031151167461 = plus petit composite
    fort-pseudopremier pour ces 12 bases), probabiliste au-delà (usage
    pédagogique : vérifier que p et n sont premiers).
    """
    if n < 2:
        return False
    for q in _SMALL_PRIMES:
        if n % q == 0:
            return n == q
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in _SMALL_PRIMES:
        x = pow_mod(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True
