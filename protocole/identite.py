# ============================================================================
# protocole/identite.py - SUPI, SUCI et SIDF (TS 23.003 2.2B, TS 33.501 6.12, annexe C)
#
# Le SUCI cache la partie MSIN du SUPI ; MCC et MNC restent en clair pour le routage.
# Schemas de protection :
#   0  nul              MSIN en clair (mode de comparaison, EF3)
#   1  ECIES profil A   X25519                  (norme)
#   2  ECIES profil B   secp256r1               (norme)
#   12 RSA PKCS#1 v1.5  schema propre au projet (identifiant "specifique a l'operateur")
# Identite NAS (5GS mobile identity, type SUCI) :
#   octet 1 : (format SUPI << 4) | 1 ; MCC/MNC (3 octets BCD) ; indicateur de routage (2) ;
#   schema (1) ; identifiant de cle du reseau nominal (1) ; sortie du schema
# ============================================================================
from crypto import ecies, rsa

SCHEMA_NUL, SCHEMA_A, SCHEMA_B, SCHEMA_RSA = 0, 1, 2, 12
NOMS_SCHEMA = {0: "nul (en clair)", 1: "ECIES profil A (X25519)", 2: "ECIES profil B (P-256)",
               12: "RSA PKCS#1 v1.5 (projet)"}
SCHEMA_PAR_NOM = {"null": 0, "nul": 0, "ecies-a": 1, "ecies-b": 2, "rsa": 12}


class SuciInvalide(Exception):
    """Erreur unique : aucune indication sur la cause (menace T10)."""


def bcd(chiffres):
    """Chiffres decimaux -> BCD, premier chiffre dans le quartet de poids faible, F de bourrage."""
    if len(chiffres) % 2:
        chiffres += "F"
    return bytes(int(chiffres[i + 1], 16) << 4 | int(chiffres[i], 16) for i in range(0, len(chiffres), 2))


def bcd_vers_chiffres(b):
    s = ""
    for o in b:
        s += f"{o & 0xF:X}{o >> 4:X}"
    return s.rstrip("F")


def _mccmnc(mcc, mnc):
    mnc3 = mnc + "F" if len(mnc) == 2 else mnc
    return bytes([int(mcc[1]) << 4 | int(mcc[0]),
                  int(mnc3[2], 16) << 4 | int(mcc[2]),
                  int(mnc3[1]) << 4 | int(mnc3[0])])


def _lire_mccmnc(b):
    mcc = f"{b[0] & 0xF}{b[0] >> 4}{b[1] & 0xF}"
    mnc3 = b[1] >> 4
    mnc = f"{b[2] & 0xF}{b[2] >> 4}" + ("" if mnc3 == 0xF else str(mnc3))
    return mcc, mnc


def separer_supi(supi, mcc, mnc):
    if not supi.startswith(mcc + mnc):
        raise ValueError("SUPI incoherent avec MCC/MNC")
    return supi[len(mcc) + len(mnc):]


def construire_suci(supi, mcc, mnc, schema, cle_reseau=None, id_cle=1, indic_routage="0000"):
    """Retourne l'identite 5GS (octets) pour l'UE.
    cle_reseau : cle publique du reseau nominal : (e, n) pour RSA, octets pour ECIES."""
    msin = bcd(separer_supi(supi, mcc, mnc))
    if schema == SCHEMA_NUL:
        sortie = msin
    elif schema == SCHEMA_RSA:
        sortie = rsa.rsa_chiffrer(msin, cle_reseau)
    elif schema in (SCHEMA_A, SCHEMA_B):
        sortie = ecies.chiffrer("A" if schema == SCHEMA_A else "B", cle_reseau, msin)
    else:
        raise ValueError("schema de protection inconnu")
    ri = bcd(indic_routage.ljust(4, "F"))
    return bytes([0x01]) + _mccmnc(mcc, mnc) + ri + bytes([schema, id_cle]) + sortie


def analyser_suci(identite):
    """Decoupe l'identite : retourne un dict (mcc, mnc, schema, id_cle, sortie). Leve SuciInvalide."""
    if len(identite) < 9 or identite[0] & 0x07 != 0x01:
        raise SuciInvalide()
    mcc, mnc = _lire_mccmnc(identite[1:4])
    return {"mcc": mcc, "mnc": mnc, "ri": bcd_vers_chiffres(identite[4:6]), "schema": identite[6],
            "id_cle": identite[7], "sortie": identite[8:]}


def deconcealer(identite, cles_reseau):
    """SIDF (dans l'UDM) : retrouve le SUPI. cles_reseau : {schema: cle privee}.
    Toute erreur (format, bourrage, MAC) produit la meme exception SuciInvalide."""
    try:
        s = analyser_suci(identite)
        schema = s["schema"]
        if schema == SCHEMA_NUL:
            msin = s["sortie"]
        elif schema == SCHEMA_RSA:
            msin = rsa.rsa_dechiffrer(s["sortie"], cles_reseau[SCHEMA_RSA])
        elif schema in (SCHEMA_A, SCHEMA_B):
            msin = ecies.dechiffrer("A" if schema == SCHEMA_A else "B", cles_reseau[schema], s["sortie"])
        else:
            raise SuciInvalide()
        chiffres = bcd_vers_chiffres(msin)
        if not chiffres.isdigit():
            raise SuciInvalide()
        return s["mcc"] + s["mnc"] + chiffres
    except SuciInvalide:
        raise
    except Exception:
        raise SuciInvalide() from None
