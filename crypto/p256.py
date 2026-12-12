# ============================================================================
# crypto/p256.py - Courbe NIST P-256 (secp256r1) : ECDH du profil B du SUCI (TS 33.501 C.3)
# Coordonnees de Jacobi, entiers Python. Code pedagogique, non constant en temps.
# ============================================================================
import secrets

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _double(pt):
    x, y, z = pt
    if y == 0 or z == 0:
        return (1, 1, 0)
    s = 4 * x * y * y % P
    m = (3 * x * x + A * pow(z, 4, P)) % P
    x2 = (m * m - 2 * s) % P
    y2 = (m * (s - x2) - 8 * pow(y, 4, P)) % P
    return (x2, y2, 2 * y * z % P)


def _add(p1, p2):
    if p1[2] == 0:
        return p2
    if p2[2] == 0:
        return p1
    x1, y1, z1 = p1; x2, y2, z2 = p2
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _double(p1) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P; h3 = h * h2 % P
    x3 = (r * r - h3 - 2 * u1 * h2) % P
    y3 = (r * (u1 * h2 - x3) - s1 * h3) % P
    return (x3, y3, h * z1 * z2 % P)


def multiplier(k, pt):
    """k * pt, pt en affine (x, y) ; retourne un point affine."""
    r, q = (1, 1, 0), (pt[0], pt[1], 1)
    while k:
        if k & 1:
            r = _add(r, q)
        q = _double(q)
        k >>= 1
    if r[2] == 0:
        raise ValueError("point a l'infini")
    zi = pow(r[2], P - 2, P)
    return (r[0] * zi * zi % P, r[1] * pow(zi, 3, P) % P)


def sur_la_courbe(pt):
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def comprimer(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def decomprimer(octets):
    if len(octets) != 33 or octets[0] not in (2, 3):
        raise ValueError("point comprime invalide")
    x = int.from_bytes(octets[1:], "big")
    y = pow((x ** 3 + A * x + B) % P, (P + 1) // 4, P)      # P = 3 mod 4
    if (y * y - (x ** 3 + A * x + B)) % P != 0:
        raise ValueError("point hors courbe")
    if (y & 1) != (octets[0] & 1):
        y = P - y
    return (x, y)


def generer_paire():
    """(cle privee : 32 octets, cle publique comprimee : 33 octets)."""
    d = secrets.randbelow(N - 1) + 1
    return d.to_bytes(32, "big"), comprimer(multiplier(d, G))


def ecdh(priv, pub_comprimee):
    """Secret partage : coordonnee x (32 octets)."""
    pt = decomprimer(pub_comprimee)
    return multiplier(int.from_bytes(priv, "big"), pt)[0].to_bytes(32, "big")
