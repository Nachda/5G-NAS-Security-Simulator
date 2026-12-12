# ============================================================================
# crypto/ecies.py - ECIES du SUCI 5G (3GPP TS 33.501 annexe C.3), profils A et B
#
#   Profil A : courbe 25519 (X25519, RFC 7748), cle ephemere de 32 octets
#   Profil B : courbe secp256r1 (P-256), cle ephemere comprimee de 33 octets
#
#   1. Paire ephemere (UE) ; secret partage Z = ECDH(eph_priv, cle_publique_reseau)
#   2. KDF ANSI-X9.63 / SHA-256 : K = SHA256(Z||ctr||SharedInfo1) concatenes, SharedInfo1 = cle
#      ephemere publique ; 64 octets = cle de chiffrement (16) || ICB (16) || cle de MAC (32)
#   3. Chiffrement AES-128-CTR (ICB), MAC = HMAC-SHA-256(cle de MAC, chiffre)[:8]
#   4. Sortie = cle ephemere publique || chiffre || MAC
# Profil B valide sur les donnees de test officielles de TS 33.501 C.4 (tests/test_ecies.py).
# ============================================================================
import hashlib
import hmac
import secrets

from . import p256, x25519
from .aes import ctr_xcrypt

LONG_PUB = {"A": 32, "B": 33}
LONG_MAC = 8


def kdf_x963(z, shared_info, longueur):
    sortie, ctr = b"", 1
    while len(sortie) < longueur:
        sortie += hashlib.sha256(z + ctr.to_bytes(4, "big") + shared_info).digest()
        ctr += 1
    return sortie[:longueur]


def generer_paire_reseau(profil):
    return (x25519 if profil == "A" else p256).generer_paire()


def _secret(profil, priv, pub):
    return x25519.x25519(priv, pub) if profil == "A" else p256.ecdh(priv, pub)


def _cles(profil, priv, pub, pub_eph):
    k = kdf_x963(_secret(profil, priv, pub), pub_eph, 64)
    return k[:16], k[16:32], k[32:]


def chiffrer(profil, pub_reseau, clair, eph_priv=None):
    """Retourne la sortie du schema (cle ephemere || chiffre || MAC)."""
    if eph_priv is None:
        eph_priv, eph_pub = generer_paire_reseau(profil)
    else:
        eph_pub = (x25519.x25519(eph_priv, x25519.BASE) if profil == "A"
                   else p256.comprimer(p256.multiplier(int.from_bytes(eph_priv, "big"), p256.G)))
    enc, icb, mac_key = _cles(profil, eph_priv, pub_reseau, eph_pub)
    chiffre = ctr_xcrypt(clair, enc, icb)
    tag = hmac.new(mac_key, chiffre, hashlib.sha256).digest()[:LONG_MAC]
    return eph_pub + chiffre + tag


def dechiffrer(profil, priv_reseau, sortie):
    """Retourne le clair, ou leve ValueError (message d'erreur unique, sans detail)."""
    lp = LONG_PUB[profil]
    if len(sortie) < lp + LONG_MAC:
        raise ValueError("SUCI invalide")
    eph_pub, chiffre, tag = sortie[:lp], sortie[lp:-LONG_MAC], sortie[-LONG_MAC:]
    try:
        enc, icb, mac_key = _cles(profil, priv_reseau, eph_pub, eph_pub)
    except Exception:
        raise ValueError("SUCI invalide") from None
    attendu = hmac.new(mac_key, chiffre, hashlib.sha256).digest()[:LONG_MAC]
    if not hmac.compare_digest(attendu, tag):
        raise ValueError("SUCI invalide")
    return ctr_xcrypt(chiffre, enc, icb)
