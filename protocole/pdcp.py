# ============================================================================
# protocole/pdcp.py - PDCP de l'interface radio Uu (TS 38.323) : SRB1 et DRB1
#
# PDU de donnees, SN sur 12 bits :
#   SRB : [0000 SN(4)] [SN(8)] | donnees | MAC-I(4)
#   DRB : [1000 SN(4)] [SN(8)] | donnees | MAC-I(4) (si integrite activee)
# COUNT = HFN << 12 | SN.  MAC-I = 128-NIA2 sur (en-tete || donnees EN CLAIR) ; ensuite
# (donnees || MAC-I) sont chiffrees par 128-NEA2 : l'ordre de PDCP est donc MAC puis
# chiffrement (contrairement au NAS). Avant l'activation de la securite d'acces, le MAC-I
# d'un SRB est a zero. BEARER = identite du support radio - 1.
# ============================================================================
import time

from crypto import kdf
from crypto.eia2 import nea2, nia2_mac
from .count import CompteurEmission, FenetreCount
from .format import DL, UL
from .verif import Protections, egal_cst


class PDCP:
    def __init__(self, nom, bearer, role, drb=False, prot=None, mac_len=4):
        self.nom, self.bearer, self.role, self.drb = nom, bearer, role, drb
        self.prot = prot or Protections()
        self.mac_len = mac_len
        self.dir_tx, self.dir_rx = (UL, DL) if role == "ue" else (DL, UL)
        self.tx, self.rx = CompteurEmission(12), FenetreCount(12)
        self.k_int = self.k_enc = None
        self.alg_int = self.alg_enc = 0
        self.int_tx = self.int_rx = self.enc_tx = self.enc_rx = False

    def configurer(self, k_int, k_enc, alg_int, alg_enc):
        self.k_int, self.k_enc, self.alg_int, self.alg_enc = k_int, k_enc, alg_int, alg_enc

    def activer(self, int_tx=None, int_rx=None, enc_tx=None, enc_rx=None):
        if int_tx is not None: self.int_tx = int_tx
        if int_rx is not None: self.int_rx = int_rx
        if enc_tx is not None: self.enc_tx = enc_tx
        if enc_rx is not None: self.enc_rx = enc_rx

    def _entete(self, sn):
        return bytes([(0x80 if self.drb else 0) | (sn >> 8), sn & 0xFF])

    def emettre(self, donnees):
        count, sn = self.tx.suivant()
        ent = self._entete(sn)
        t0 = time.perf_counter()
        avec_mac = self.int_tx or not self.drb
        if avec_mac:
            mac = nia2_mac(self.k_int, count, self.bearer, self.dir_tx, ent + donnees, self.mac_len) \
                if self.int_tx and self.alg_int else bytes(self.mac_len)
        else:
            mac = b""
        t1 = time.perf_counter()
        corps = donnees + mac
        chiffre = self.enc_tx and self.alg_enc
        if chiffre:
            corps = nea2(self.k_enc, count, self.bearer, self.dir_tx, corps)
        t2 = time.perf_counter()
        pdu = ent + corps
        info = {"count": count, "sn": sn, "bearer": self.bearer, "sens": self.dir_tx,
                "integrite": bool(self.int_tx and self.alg_int), "chiffrement": bool(chiffre),
                "nia": self.alg_int if self.int_tx else None, "nea": self.alg_enc if chiffre else None,
                "mac": mac.hex(),
                "champs": [["En-tête PDCP", 2], ["Données", len(donnees)]] + ([["MAC-I", len(mac)]] if mac else []),
                "dur_mac_ms": (t1 - t0) * 1000, "dur_enc_ms": (t2 - t1) * 1000}
        return pdu, info

    def recevoir(self, pdu):
        """Retourne (ok, raison, donnees, info)."""
        info = {"count": None, "dernier_count": self.rx.dernier, "mac_recu": "", "mac_calc": "",
                "bearer": self.bearer, "sens": self.dir_rx, "nia": self.alg_int if self.int_rx else None,
                "nea": self.alg_enc if self.enc_rx else None,
                "integrite": bool(self.int_rx and self.alg_int), "chiffrement": bool(self.enc_rx and self.alg_enc)}
        avec_mac = self.int_rx or not self.drb
        ml = self.mac_len if avec_mac else 0
        if len(pdu) < 2 + ml:
            return False, "PDU PDCP trop court", b"", info
        if bool(pdu[0] & 0x80) != self.drb:
            return False, "en-tête PDCP incohérent", b"", info
        sn = ((pdu[0] & 0x0F) << 8) | pdu[1]
        count = self.rx.estimer(sn)
        info["count"], info["sn"] = count, sn
        if self.prot.count_check and self.rx.deja_vu(count):
            return False, f"COUNT {count} déjà vu (dernier = {self.rx.dernier}) : rejeu", b"", info
        t0 = time.perf_counter()
        corps = pdu[2:]
        if self.enc_rx and self.alg_enc:
            corps = nea2(self.k_enc, count, self.bearer, self.dir_rx, corps)
        t1 = time.perf_counter()
        donnees, mac_recu = corps[:len(corps) - ml], corps[len(corps) - ml:]
        if avec_mac:
            info["mac_recu"] = mac_recu.hex()
            if self.int_rx and self.alg_int:
                calc = nia2_mac(self.k_int, count, self.bearer, self.dir_rx, pdu[:2] + donnees, ml)
                info["mac_calc"] = calc.hex()
                info["dur_mac_ms"] = (time.perf_counter() - t1) * 1000
                if self.prot.mac_check and not egal_cst(calc, mac_recu):
                    return False, "MAC-I invalide : message modifié ou mauvaise clé", b"", info
        info["dur_enc_ms"] = (t1 - t0) * 1000
        self.rx.accepter(count)
        return True, "", donnees, info
