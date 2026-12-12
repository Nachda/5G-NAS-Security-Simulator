# ============================================================================
# protocole/nas.py - NAS 5GMM (TS 24.501) et sa protection (TS 33.501 6.4)
#
# Message NAS protege :  EPD(0x7E) | SHT | MAC(4) | SQN(1) | message NAS en clair ou chiffre
#   SHT 0 : non protege                 SHT 3 : integrite, NOUVEAU contexte (Security Mode Command)
#   SHT 1 : integrite                   SHT 4 : integrite + chiffrement, NOUVEAU contexte (SMC Complete)
#   SHT 2 : integrite + chiffrement
# Protection : on CHIFFRE d'abord (128-NEA2) puis on calcule le MAC (128-NIA2) sur SQN || chiffre,
# avec NAS COUNT = 0x00 | HFN(16) | SQN(8), BEARER = 1, DIRECTION = 0 (UL) / 1 (DL).
# Le MAC est verifie AVANT le dechiffrement. Les cles viennent de K_AMF (crypto/kdf.py).
# ============================================================================
import time
from dataclasses import dataclass, field

from crypto import kdf
from crypto.eia2 import nea2, nia2_mac
from . import tlv
from .count import CompteurEmission, FenetreCount
from .format import BEARER_NAS, DL, UL, NOM_ALGO_CHIFFREMENT, NOM_ALGO_INTEGRITE
from .verif import Protections, egal_cst

EPD_5GMM = 0x7E
SHT_NON, SHT_I, SHT_IC, SHT_I_NEUF, SHT_IC_NEUF = 0, 1, 2, 3, 4

# types de message 5GMM (TS 24.501 tableau 9.7.1)
REG_REQUEST, REG_ACCEPT, REG_COMPLETE, REG_REJECT = 0x41, 0x42, 0x43, 0x44
AUTH_REQUEST, AUTH_RESPONSE, AUTH_REJECT, AUTH_FAILURE = 0x56, 0x57, 0x58, 0x59
SMC, SMC_COMPLETE, SMC_REJECT = 0x5D, 0x5E, 0x5F
NOMS = {REG_REQUEST: "Registration Request", REG_ACCEPT: "Registration Accept",
        REG_COMPLETE: "Registration Complete", REG_REJECT: "Registration Reject",
        AUTH_REQUEST: "Authentication Request", AUTH_RESPONSE: "Authentication Response",
        AUTH_REJECT: "Authentication Reject", AUTH_FAILURE: "Authentication Failure",
        SMC: "Security Mode Command", SMC_COMPLETE: "Security Mode Complete",
        SMC_REJECT: "Security Mode Reject"}

# causes 5GMM (TS 24.501 9.11.3.2)
CAUSE_MAC_FAILURE, CAUSE_SYNCH_FAILURE = 20, 21
CAUSE_ILLEGAL_UE, CAUSE_PLMN_NON_AUTORISE = 3, 11
CAUSE_UE_SECURITY_CAP_MISMATCH = 23

# messages acceptes sans protection (TS 24.501 4.4.4.3)
NON_PROTEGES_UL = (REG_REQUEST, AUTH_RESPONSE, AUTH_FAILURE)
NON_PROTEGES_DL = (AUTH_REQUEST, AUTH_REJECT, REG_REJECT)


# ---------------------------------------------------------------- messages en clair
def construire(type_, **kw):
    """Message 5GMM en clair : EPD | SHT=0 | type | contenu."""
    ent = bytes([EPD_5GMM, 0x00, type_])
    if type_ == REG_REQUEST:
        ident = kw["identite"]
        corps = bytes([(7 << 4) | 0x01]) + len(ident).to_bytes(2, "big") + ident
        corps += bytes([0x2E, 2, kw["ea"], kw["ia"]])
    elif type_ == AUTH_REQUEST:
        corps = bytes([0x00, 2]) + kw.get("abba", b"\x00\x00") + bytes([0x21]) + kw["rand"] + bytes([0x20, 16]) + kw["autn"]
    elif type_ == AUTH_RESPONSE:
        corps = bytes([0x2D, 16]) + kw["res_star"]
    elif type_ == AUTH_FAILURE:
        corps = bytes([kw["cause"]])
        if kw.get("auts"):
            corps += bytes([0x30, 14]) + kw["auts"]
    elif type_ == SMC:
        corps = bytes([(kw["nea"] << 4) | kw["nia"], 0x00, 2, kw["ea"], kw["ia"]])
    elif type_ == REG_ACCEPT:
        guti = kw["guti"]
        corps = bytes([1, 0x01, 0x77]) + len(guti).to_bytes(2, "big") + guti
    elif type_ == REG_REJECT:
        corps = bytes([kw["cause"]])
    elif type_ in (SMC_COMPLETE, REG_COMPLETE, AUTH_REJECT):
        corps = b""
    else:
        raise ValueError("type NAS inconnu")
    return ent + corps


def analyser(msg):
    """message en clair -> (type, champs). Leve ValueError si invalide."""
    if len(msg) < 3 or msg[0] != EPD_5GMM:
        raise ValueError("NAS : en-tete invalide")
    t, c, ch = msg[2], msg[3:], {}
    try:
        if t == REG_REQUEST:
            n = int.from_bytes(c[1:3], "big")
            ch["identite"] = c[3:3 + n]
            reste = c[3 + n:]
            if reste[0] != 0x2E:
                raise ValueError
            ch["ea"], ch["ia"] = reste[2], reste[3]
        elif t == AUTH_REQUEST:
            if c[1] != 2 or c[4] != 0x21 or c[21] != 0x20 or c[22] != 16:
                raise ValueError
            ch["abba"], ch["rand"], ch["autn"] = c[2:4], c[5:21], c[23:39]
            if len(ch["autn"]) != 16:
                raise ValueError
        elif t == AUTH_RESPONSE:
            if c[0] != 0x2D or c[1] != 16 or len(c) != 18:
                raise ValueError
            ch["res_star"] = c[2:18]
        elif t == AUTH_FAILURE:
            ch["cause"] = c[0]
            if len(c) > 1:
                if c[1] != 0x30 or c[2] != 14 or len(c) != 17:
                    raise ValueError
                ch["auts"] = c[3:17]
        elif t == SMC:
            ch["nea"], ch["nia"] = c[0] >> 4, c[0] & 0xF
            ch["ea"], ch["ia"] = c[3], c[4]
        elif t == REG_ACCEPT:
            n = int.from_bytes(c[3:5], "big")
            ch["guti"] = c[5:5 + n]
        elif t == REG_REJECT:
            ch["cause"] = c[0]
    except (IndexError, ValueError):
        raise ValueError("NAS : champs invalides") from None
    return t, ch


# ---------------------------------------------------------------- contexte de securite
@dataclass
class ContexteNAS:
    """Contexte de securite NAS d'un cote (UE ou AMF)."""
    role: str                         # "ue" ou "amf"
    k_amf: bytes
    alg_int: int
    alg_enc: int
    prot: Protections = field(default_factory=Protections)
    k_int: bytes = b""
    k_enc: bytes = b""

    def __post_init__(self):
        self.k_int = kdf.derive_cle_algo(self.k_amf, kdf.ALGO_NAS_INT, self.alg_int)
        self.k_enc = kdf.derive_cle_algo(self.k_amf, kdf.ALGO_NAS_ENC, self.alg_enc)
        self.dir_tx, self.dir_rx = (UL, DL) if self.role == "ue" else (DL, UL)
        self.tx = CompteurEmission(8)
        self.rx = FenetreCount(8)

    def cles(self):
        return {"K_NASint": self.k_int, "K_NASenc": self.k_enc}


def proteger(msg, sht, ctx):
    """Retourne (pdu, info)."""
    count, sqn = ctx.tx.suivant()
    chiffre = sht in (SHT_IC, SHT_IC_NEUF)
    t0 = time.perf_counter()
    corps = nea2(ctx.k_enc, count, BEARER_NAS, ctx.dir_tx, msg) if chiffre and ctx.alg_enc else msg
    t1 = time.perf_counter()
    entree = bytes([sqn]) + corps
    mac = nia2_mac(ctx.k_int, count, BEARER_NAS, ctx.dir_tx, entree) if ctx.alg_int else bytes(4)
    t2 = time.perf_counter()
    pdu = bytes([EPD_5GMM, sht]) + mac + entree
    info = {"sht": sht, "count": count, "sqn": sqn, "bearer": BEARER_NAS, "sens": ctx.dir_tx,
            "integrite": bool(ctx.alg_int), "chiffrement": bool(chiffre and ctx.alg_enc),
            "nia": ctx.alg_int, "nea": ctx.alg_enc, "mac": mac.hex(),
            "champs": [["EPD", 1], ["SHT", 1], ["MAC", 4], ["SQN", 1], ["Message NAS", len(corps)]],
            "dur_enc_ms": (t1 - t0) * 1000, "dur_mac_ms": (t2 - t1) * 1000}
    return pdu, info


def non_protege(msg):
    """Message NAS envoye tel quel (SHT = 0) : le message en clair est le PDU."""
    info = {"sht": 0, "count": None, "integrite": False, "chiffrement": False, "nia": None, "nea": None,
            "champs": [["EPD", 1], ["SHT", 1], ["Type", 1], ["Contenu", len(msg) - 3]]}
    return msg, info


def sht_de(pdu):
    return pdu[1] & 0x0F if len(pdu) > 1 else None


def lire_algos_smc(pdu):
    """Algorithmes choisis annonces dans un Security Mode Command (message non chiffre)."""
    msg = pdu[7:]
    if len(pdu) < 11 or msg[2] != SMC:
        raise ValueError("pas un Security Mode Command")
    return msg[3] & 0xF, msg[3] >> 4        # (nia, nea)


def verifier(pdu, ctx):
    """Retourne (ok, raison, message_clair, info). Ordre : MAC, COUNT, dechiffrement."""
    info = {"count": None, "dernier_count": ctx.rx.dernier, "mac_recu": "", "mac_calc": "", "bearer": BEARER_NAS,
            "sens": ctx.dir_rx, "nia": ctx.alg_int, "nea": ctx.alg_enc}
    if len(pdu) < 8 or pdu[0] != EPD_5GMM:
        return False, "NAS protégé trop court ou en-tête invalide", b"", info
    sht = pdu[1] & 0x0F
    mac_recu, sqn, corps = pdu[2:6], pdu[6], pdu[7:]
    info.update(sht=sht, sqn=sqn, mac_recu=mac_recu.hex(), integrite=bool(ctx.alg_int),
                chiffrement=sht in (SHT_IC, SHT_IC_NEUF) and bool(ctx.alg_enc))
    count = ctx.rx.estimer(sqn)
    info["count"] = count
    t0 = time.perf_counter()
    calc = nia2_mac(ctx.k_int, count, BEARER_NAS, ctx.dir_rx, pdu[6:]) if ctx.alg_int else bytes(4)
    info["mac_calc"] = calc.hex()
    info["dur_mac_ms"] = (time.perf_counter() - t0) * 1000
    if ctx.prot.mac_check and not egal_cst(calc, mac_recu):
        return False, "MAC-I invalide : message modifié ou mauvaise clé", b"", info
    if ctx.prot.count_check and ctx.rx.deja_vu(count):
        return False, f"NAS COUNT {count} déjà vu (dernier = {ctx.rx.dernier}) : rejeu", b"", info
    ctx.rx.accepter(count)
    t1 = time.perf_counter()
    clair = nea2(ctx.k_enc, count, BEARER_NAS, ctx.dir_rx, corps) if info["chiffrement"] else corps
    info["dur_enc_ms"] = (time.perf_counter() - t1) * 1000
    return True, "", clair, info
