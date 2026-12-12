# ============================================================================
# crypto/kdf.py - Fonctions de derivation de cles
#
# KDF 3GPP (TS 33.220 annexe B.2.0, employee par TS 33.501 annexe A) :
#     cle_derivee = HMAC-SHA-256(KEY, S)
#     S = FC || P0 || L0 || P1 || L1 || ...      (Li = longueur de Pi sur 2 octets)
#
# Chaque derivation de la hierarchie 5G a son code FC (0x69 a 0x6E ici).
# HMAC et SHA-256 viennent de la bibliotheque standard (autorise par le cahier, 1.2).
#
# kdf_simple() est la KDF du cahier (partie 7.3) : HMAC(cle, etiquette||0x00||contexte)[:16],
# conservee pour le mode AKA=simple.
# ============================================================================
import hashlib
import hmac

FC_KAUSF = 0x6A
FC_RES_STAR = 0x6B
FC_KSEAF = 0x6C
FC_KAMF = 0x6D
FC_ALGO = 0x69
FC_KGNB = 0x6E

# Table A.8-1 de TS 33.501 : type d'algorithme (P0 de la derivation 0x69)
ALGO_NAS_ENC, ALGO_NAS_INT = 0x01, 0x02
ALGO_RRC_ENC, ALGO_RRC_INT = 0x03, 0x04
ALGO_UP_ENC, ALGO_UP_INT = 0x05, 0x06

ACCES_3GPP = 0x01        # table A.9-1 : distinguant d'acces


def kdf_3gpp(key, fc, *params):
    """HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 ...) -> 32 octets."""
    s = bytes([fc])
    for p in params:
        if len(p) > 0xFFFF:
            raise ValueError("parametre trop long")
        s += bytes(p) + len(p).to_bytes(2, "big")
    return hmac.new(bytes(key), s, hashlib.sha256).digest()


def nom_reseau_service(mcc, mnc):
    """Serving network name (TS 24.501 9.12.1) : '5G:mnc001.mcc001.3gppnetwork.org'."""
    return f"5G:mnc{str(mnc).zfill(3)}.mcc{mcc}.3gppnetwork.org"


def derive_kausf(ck, ik, sn_name, sqn_xor_ak):
    return kdf_3gpp(ck + ik, FC_KAUSF, sn_name.encode(), sqn_xor_ak)


def derive_res_star(ck, ik, sn_name, rand, res):
    """RES* / XRES* : 128 bits de poids faible de la sortie (A.4)."""
    return kdf_3gpp(ck + ik, FC_RES_STAR, sn_name.encode(), rand, res)[16:]


def derive_kseaf(kausf, sn_name):
    return kdf_3gpp(kausf, FC_KSEAF, sn_name.encode())


def derive_kamf(kseaf, supi, abba=b"\x00\x00"):
    """K_AMF (256 bits) : P0 = SUPI (chaine de chiffres), P1 = ABBA."""
    return kdf_3gpp(kseaf, FC_KAMF, supi.encode(), abba)


def derive_cle_algo(k, type_algo, id_algo):
    """Cle d'algorithme NAS/RRC/UP : 128 bits de poids faible (A.8)."""
    return kdf_3gpp(k, FC_ALGO, bytes([type_algo]), bytes([id_algo & 0x0F]))[16:]


def derive_kgnb(kamf, nas_count_ul, acces=ACCES_3GPP):
    """K_gNB (256 bits) : P0 = COUNT NAS montant (4 octets), P1 = type d'acces (A.9)."""
    return kdf_3gpp(kamf, FC_KGNB, nas_count_ul.to_bytes(4, "big"), bytes([acces]))


def hres_star(rand, res_star):
    """HRES* / HXRES* = 128 bits de poids faible de SHA-256(RAND || RES*) (A.5)."""
    return hashlib.sha256(rand + res_star).digest()[16:]


# --- KDF simplifiee du cahier (partie 7.3) -----------------------------------
def kdf_simple(cle, etiquette, contexte=b"", longueur=16):
    if isinstance(etiquette, str):
        etiquette = etiquette.encode()
    return hmac.new(bytes(cle), etiquette + b"\x00" + contexte, hashlib.sha256).digest()[:longueur]


def hmac_tronque(cle, message, longueur):
    return hmac.new(bytes(cle), message, hashlib.sha256).digest()[:longueur]


def empreinte(cle):
    """Empreinte de 8 caracteres hexadecimaux : le seul trace d'une cle dans les journaux."""
    return hashlib.sha256(b"fp" + bytes(cle)).digest()[:4].hex()
