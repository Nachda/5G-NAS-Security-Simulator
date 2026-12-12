# ============================================================================
# protocole/format.py - Trames sur les sockets, identifiants et noms de messages
#
# Trame (cahier 8.1) : longueur (2 octets) | type (1 octet) | contenu
#   - interface radio Uu (UE <-> canal <-> gNB) : type = identite du canal logique (LCID)
#   - interface N2 (gNB <-> AMF)               : type = code de procedure NGAP
# ============================================================================
import hashlib
import struct

# --- Canaux logiques de l'interface radio ---------------------------------------
LCID_SRB0 = 0      # RRC sans PDCP : RRCSetupRequest / RRCSetup
LCID_SRB1 = 1      # RRC et NAS, via PDCP
LCID_DRB1 = 4      # donnees utilisateur, via PDCP

# BEARER entrant dans NIA/NEA = identite du support radio - 1 (TS 33.501 annexe D)
BEARER_SRB1 = 0
BEARER_DRB1 = 0
BEARER_NAS = 1     # acces 3GPP (TS 33.501 6.4.3)
UL, DL = 0, 1      # DIRECTION : 0 = UE -> reseau, 1 = reseau -> UE

# --- Algorithmes ------------------------------------------------------------------
NEA0, NEA2 = 0, 2
NIA0, NIA2 = 0, 2
NOM_ALGO_CHIFFREMENT = {0: "128-NEA0 (nul)", 2: "128-NEA2"}
NOM_ALGO_INTEGRITE = {0: "128-NIA0 (nul)", 2: "128-NIA2"}

# Capacites de securite de l'UE (octets de TS 24.501 9.11.3.54 : EA0=0x80, EA1=0x40, EA2=0x20, EA3=0x10)
CAP_EA0, CAP_EA2 = 0x80, 0x20
CAP_IA0, CAP_IA2 = 0x80, 0x20


def bit_algo(id_algo):
    return 0x80 >> id_algo


# --- Etapes de l'attachement (affichees dans l'interface) ----------------------
ETAPES = [
    (1, "Connexion radio"), (2, "Demande d'enregistrement"), (3, "SUCI déchiffré"),
    (4, "Vecteur d'authentification"), (5, "Défi envoyé"), (6, "L'UE vérifie"),
    (7, "Réponse de l'UE"), (8, "Réponse confirmée"), (9, "Mode sécurisé NAS"),
    (10, "K_gNB remise"), (11, "Mode sécurisé radio"), (12, "Reconfiguration"),
    (13, "Enregistrement accepté"), (14, "Données"),
]


# --- Trames -----------------------------------------------------------------------
def encoder_trame(type_, contenu):
    if len(contenu) > 0xFFFF - 1:
        raise ValueError("trame trop longue")
    return struct.pack(">HB", len(contenu) + 1, type_) + contenu


def lire_exactement(sock, n):
    buf = bytearray()
    while len(buf) < n:
        morceau = sock.recv(n - len(buf))
        if not morceau:
            raise ConnectionError("connexion fermee")
        buf.extend(morceau)
    return bytes(buf)


def envoyer_trame(sock, type_, contenu):
    sock.sendall(encoder_trame(type_, contenu))


def recevoir_trame(sock):
    """Retourne (type, contenu). Leve ConnectionError a la fermeture."""
    (longueur,) = struct.unpack(">H", lire_exactement(sock, 2))
    if longueur < 1:
        raise ValueError("trame vide")
    corps = lire_exactement(sock, longueur)
    return corps[0], corps[1:]


def empreinte_trame(type_, contenu):
    """Identifiant court d'une trame (sert a relier emission, canal et reception dans le journal)."""
    return hashlib.sha256(bytes([type_]) + contenu).hexdigest()[:10]
