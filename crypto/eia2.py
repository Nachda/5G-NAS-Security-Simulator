# ============================================================================
# crypto/eia2.py - 128-NIA2 (integrite) et 128-NEA2 (chiffrement) de la 5G
# (128-EIA2 / 128-EEA2 en 4G). Construits sur AES-CMAC et AES-CTR ecrits a la main.
#
# En-tete de 64 bits commun aux deux :
#     COUNT (32) || BEARER (5) || DIRECTION (1) || 26 zeros
#
#   NIA2 : MAC-I = AES-CMAC(K_int, en-tete(64) || message)[:32 bits]
#   NEA2 : AES-CTR(K_enc), bloc compteur initial = en-tete(64) || 64 zeros
#
# DIRECTION : 0 = UE -> reseau (UL), 1 = reseau -> UE (DL).
# Reference : 3GPP TS 33.501 annexe D, TS 33.401 annexe B.
# ============================================================================
from .aes import ctr_xcrypt
from .cmac import aes_cmac


def entete64(count, bearer, direction):
    if not (0 <= bearer < 32 and direction in (0, 1)):
        raise ValueError("BEARER sur 5 bits, DIRECTION 0 ou 1")
    # COUNT(32) | BEARER(5) DIRECTION(1) 00 | 24 bits a zero  => 26 zeros en tout
    return (count.to_bytes(4, "big")
            + bytes([(bearer << 3) | (direction << 2)])
            + bytes(3))


def nia2_mac(k_int, count, bearer, direction, message, longueur=4):
    """MAC-I de `longueur` octets (4 = 32 bits, comme 128-NIA2)."""
    return aes_cmac(entete64(count, bearer, direction) + message, k_int)[:longueur]


def nea2(k_enc, count, bearer, direction, donnees):
    """Chiffre ou dechiffre (CTR est symetrique)."""
    return ctr_xcrypt(donnees, k_enc, entete64(count, bearer, direction) + bytes(8))
