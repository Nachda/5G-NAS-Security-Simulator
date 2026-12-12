# ============================================================================
# protocole/aka.py - 5G-AKA (TS 33.501 6.1.3.2) : vecteurs d'authentification et verification UE
#
# Deux modes (reglage AKA du fichier .env) :
#   milenage  MILENAGE (TS 35.206, fonctions f1..f5*) : l'authentification de la norme  [defaut]
#   simple    HMAC-SHA-256, formules de la partie 7.3 du cahier (AKA simplifiee)
# Dans les deux modes AUTN = (SQN xor AK) || AMF || MAC-A (16 octets), et toute la suite est
# celle de la norme : RES*, HXRES*, K_AUSF, K_SEAF (voir crypto/kdf.py).
# ============================================================================
import hmac
import hashlib
import secrets

from crypto import kdf
from crypto.milenage import Milenage

AMF_5G = b"\x80\x00"          # bit de separation a 1 (TS 33.501 6.1.3.2.0)
DELTA_SQN = 1 << 28           # ecart maximal accepte par l'UE
CAUSE_MAC, CAUSE_SYNCH = 20, 21


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _h(cle, *parts):
    return hmac.new(cle, b"".join(parts), hashlib.sha256).digest()


class Aka:
    """Fonctions AKA du mode choisi. `opc` n'est utilise qu'en mode milenage."""

    def __init__(self, k, opc=None, mode="milenage"):
        self.k, self.opc, self.mode = bytes(k), bytes(opc) if opc else None, mode
        if mode == "milenage":
            self.m = Milenage(self.k, self.opc)

    # ---- primitives communes -------------------------------------------------
    def _f1(self, rand, sqn, amf):
        return self.m.f1(rand, sqn, amf) if self.mode == "milenage" else _h(self.k, b"AUTN", rand, sqn, amf)[:8]

    def _f1star(self, rand, sqn):
        return (self.m.f1star(rand, sqn, b"\x00\x00") if self.mode == "milenage"
                else _h(self.k, b"AUTS", rand, sqn)[:8])

    def _f2345(self, rand):
        """(RES, CK, IK, AK)"""
        if self.mode == "milenage":
            return self.m.f2345(rand)
        ckik = _h(self.k, b"CKIK", rand)
        return _h(self.k, b"RES", rand)[:8], ckik[:16], ckik[16:], bytes(6)

    def _f5star(self, rand):
        return self.m.f5star(rand) if self.mode == "milenage" else bytes(6)

    # ---- reseau (UDM / ARPF) : vecteur d'authentification de l'environnement nominal ----
    def vecteur_he(self, sqn, sn_name, rand=None):
        """Retourne {rand, autn, xres_star, kausf, ...}. sqn : 6 octets."""
        rand = rand or secrets.token_bytes(16)
        mac_a = self._f1(rand, sqn, AMF_5G)
        xres, ck, ik, ak = self._f2345(rand)
        sqn_xor_ak = _xor(sqn, ak)
        autn = sqn_xor_ak + AMF_5G + mac_a
        return {"rand": rand, "autn": autn,
                "xres_star": kdf.derive_res_star(ck, ik, sn_name, rand, xres),
                "kausf": kdf.derive_kausf(ck, ik, sn_name, sqn_xor_ak)}

    def resynchroniser(self, rand, auts):
        """UDM : retrouve SQN_MS depuis AUTS = (SQN_MS xor AK*) || MAC-S. None si MAC-S invalide."""
        if len(auts) != 14:
            return None
        sqn_ms = _xor(auts[:6], self._f5star(rand))
        if not hmac.compare_digest(self._f1star(rand, sqn_ms), auts[6:]):
            return None
        return sqn_ms

    # ---- UE (USIM) ---------------------------------------------------------------
    def verifier_autn(self, rand, autn, sqn_ms, sn_name, controle_mac=True, controle_sqn=True):
        """Retourne un dict : ok, cause (None|20|21), auts, res_star, kausf, sqn.
        sqn_ms : dernier SQN accepte (6 octets)."""
        _, ck, ik, ak = self._f2345(rand)
        res = self._f2345(rand)[0]
        sqn = _xor(autn[:6], ak)
        amf, mac_recu = autn[6:8], autn[8:16]
        resultat = {"sqn": sqn, "cause": None, "auts": None}
        if controle_mac and not hmac.compare_digest(self._f1(rand, sqn, amf), mac_recu):
            resultat.update(ok=False, cause=CAUSE_MAC)
            return resultat
        n, ms = int.from_bytes(sqn, "big"), int.from_bytes(sqn_ms, "big")
        if controle_sqn and not (ms < n <= ms + DELTA_SQN):
            auts = _xor(sqn_ms, self._f5star(rand)) + self._f1star(rand, sqn_ms)
            resultat.update(ok=False, cause=CAUSE_SYNCH, auts=auts)
            return resultat
        resultat.update(ok=True, res_star=kdf.derive_res_star(ck, ik, sn_name, rand, res),
                        kausf=kdf.derive_kausf(ck, ik, sn_name, autn[:6]))
        return resultat
