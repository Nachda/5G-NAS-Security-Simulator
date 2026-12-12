# ============================================================================
# crypto/x25519.py - X25519 (RFC 7748) : echange de cles de l'ECIES profil A du SUCI
# Echelle de Montgomery en entiers Python. Code pedagogique, non constant en temps.
# ============================================================================
import secrets

P = 2**255 - 19
A24 = 121665
BASE = (9).to_bytes(32, "little")


def _decode_scalaire(k):
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k, u):
    """Multiplication scalaire : k (32 octets), u (32 octets) -> 32 octets."""
    if len(k) != 32 or len(u) != 32:
        raise ValueError("X25519 : scalaire et point sur 32 octets")
    kk = _decode_scalaire(k)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a = (x2 + z2) % P; aa = a * a % P
        b = (x2 - z2) % P; bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P; d = (x3 - z3) % P
        da = d * a % P; cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def generer_paire():
    """(cle privee, cle publique) de 32 octets chacune."""
    sk = secrets.token_bytes(32)
    return sk, x25519(sk, BASE)
