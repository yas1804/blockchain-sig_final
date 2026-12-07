"""Réduction de réseau LLL (algorithme intégral de Cohen, 2.6.7) en arithmétique entière exacte.

Sert à l'attaque sur nonces biaisés (problème du nombre caché, HNP). Pas d'arrondi flottant :
pour des dimensions de l'ordre de 5 à 12 et des entiers de 512 bits, c'est assez rapide.
"""
from __future__ import annotations


def _dot(u, v):
    return sum(a * b for a, b in zip(u, v))


def _round_div(a: int, b: int) -> int:
    """Entier le plus proche de a/b (b > 0)."""
    return (2 * a + b) // (2 * b)


def lll(basis: list[list[int]], delta_num: int = 99, delta_den: int = 100) -> list[list[int]]:
    """Renvoie une base LLL-réduite (delta = delta_num/delta_den) du réseau engendré par `basis`.
    Les lignes doivent être linéairement indépendantes."""
    b = [None] + [list(row) for row in basis]          # indices 1..n comme dans le livre
    n = len(basis)
    d = [0] * (n + 1)
    lam = [[0] * (n + 1) for _ in range(n + 1)]
    d[0], d[1] = 1, _dot(b[1], b[1])
    k, kmax = 2, 1

    def red(k, l):
        if 2 * abs(lam[k][l]) > d[l]:
            q = _round_div(lam[k][l], d[l])
            b[k] = [x - q * y for x, y in zip(b[k], b[l])]
            lam[k][l] -= q * d[l]
            for i in range(1, l):
                lam[k][i] -= q * lam[l][i]

    def swap(k):
        b[k], b[k - 1] = b[k - 1], b[k]
        for j in range(1, k - 1):
            lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        l = lam[k][k - 1]
        B = (d[k - 2] * d[k] + l * l) // d[k - 1]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k] * lam[i][k - 1] - l * t) // d[k - 1]
            lam[i][k - 1] = (B * t + l * lam[i][k]) // d[k]
        d[k - 1] = B

    while k <= n:
        if k > kmax:                                    # Gram-Schmidt incrémental (entier)
            kmax = k
            for j in range(1, k + 1):
                u = _dot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    if u == 0:
                        raise ValueError("vecteurs linéairement dépendants")
                    d[k] = u
        red(k, k - 1)
        while k > 1 and delta_den * d[k] * d[k - 2] < delta_num * d[k - 1] ** 2 - delta_den * lam[k][k - 1] ** 2:
            swap(k)
            k = max(2, k - 1)
            red(k, k - 1)
        for l in range(k - 2, 0, -1):
            red(k, l)
        k += 1
    return b[1:]
