"""ECDSA avec nonce déterministe RFC 6979, règle low-s et vérification complète."""
import hashlib
import hmac
import secrets

from .field import inv_mod
from .weierstrass import INF, WeierstrassCurve, secp256k1


# ---------- RFC 6979 : nonce déterministe (section 3.2) ----------
def _bits2int(b: bytes, qlen: int) -> int:
    v = int.from_bytes(b, "big")
    blen = 8 * len(b)
    return v >> (blen - qlen) if blen > qlen else v


def rfc6979_nonce(x: int, h1: bytes, q: int, hash_fn=hashlib.sha256) -> int:
    """Nonce k dérivé de la clé privée x et du hash h1 du message (HMAC-DRBG)."""
    qlen = q.bit_length()
    rolen = (qlen + 7) // 8
    hlen = hash_fn().digest_size
    bx = x.to_bytes(rolen, "big") + (_bits2int(h1, qlen) % q).to_bytes(rolen, "big")

    def mac(key, data):
        return hmac.new(key, data, hash_fn).digest()

    V, K = b"\x01" * hlen, b"\x00" * hlen
    K = mac(K, V + b"\x00" + bx)
    V = mac(K, V)
    K = mac(K, V + b"\x01" + bx)
    V = mac(K, V)
    while True:
        T = b""
        while 8 * len(T) < qlen:
            V = mac(K, V)
            T += V
        k = _bits2int(T, qlen)
        if 1 <= k < q:
            return k
        K = mac(K, V + b"\x00")
        V = mac(K, V)


# ---------- ECDSA ----------
def keygen(curve: WeierstrassCurve = secp256k1):
    d = secrets.randbelow(curve.n - 1) + 1
    return d, curve.mul(d, curve.G)


def sign_digest(curve: WeierstrassCurve, d: int, z: int, k: int, low_s: bool = True):
    """Signe l'entier z (hash déjà tronqué) avec le nonce k. Renvoie (r, s).

    DANGER : k doit être secret et unique. Le paramètre explicite existe pour les
    démonstrations d'attaque (étape D) et les vecteurs de test.
    """
    n = curve.n
    if not 1 <= d < n:
        raise ValueError("clé privée hors de [1, n-1]")
    if not 1 <= k < n:
        raise ValueError("nonce hors de [1, n-1]")
    R = curve.mul(k, curve.G)
    r = R[0] % n
    if r == 0:
        raise ValueError("r = 0, choisir un autre nonce")
    s = inv_mod(k, n) * (z + r * d) % n
    if s == 0:
        raise ValueError("s = 0, choisir un autre nonce")
    if low_s and s > n // 2:
        s = n - s
    return r, s


def sign(curve: WeierstrassCurve, d: int, msg: bytes, hash_fn=hashlib.sha256, low_s: bool = True):
    h1 = hash_fn(msg).digest()
    z = _bits2int(h1, curve.n.bit_length())
    k = rfc6979_nonce(d, h1, curve.n, hash_fn)
    return sign_digest(curve, d, z, k, low_s)


def verify_digest(curve: WeierstrassCurve, Q, z: int, r: int, s: int, require_low_s: bool = True) -> bool:
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return False
    if require_low_s and s > n // 2:
        return False
    if Q is INF or not curve.is_on_curve(Q):
        return False
    w = inv_mod(s, n)
    u1, u2 = z * w % n, r * w % n
    V = curve.mul_add(u1, curve.G, u2, Q)
    if V is INF:
        return False
    return V[0] % n == r


def verify(curve: WeierstrassCurve, Q, msg: bytes, r: int, s: int,
           hash_fn=hashlib.sha256, require_low_s: bool = True) -> bool:
    z = _bits2int(hash_fn(msg).digest(), curve.n.bit_length())
    return verify_digest(curve, Q, z, r, s, require_low_s)
