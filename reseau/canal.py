# ============================================================================
# reseau/canal.py - Radio simulee entre l'UE et le gNB, MILIEU HOSTILE
#
# Il voit toutes les trames (type = canal logique LCID, contenu = RRC ou PDU PDCP) et peut les
# observer (espion), modifier, rejouer, supprimer, bruiter, remplacer par une ancienne.
# Il n'a JAMAIS aucune cle : apres l'activation de la securite il ne voit que des octets.
# Regle : {"action", "sens": "UL"|"DL", "lcid", "nieme" (n-ieme trame de ce sens/canal), "params"}
# Actions : flip, rejeu, supprime, ber, remplace_ancien, caps
# ============================================================================
import json
import os
import random
import socket
import threading

from protocole import identite, nas, rrc
from protocole.format import (CAP_EA2, DL, LCID_DRB1, LCID_SRB1, UL, empreinte_trame, envoyer_trame,
                              recevoir_trame)
from . import base
from .base import Entite

NOM_SENS = {UL: "UL", DL: "DL"}


class Canal(Entite):
    def __init__(self):
        super().__init__("canal")
        c = self.conf
        self.regles = [dict(r, _n=0) for r in c.get("regles", [])]
        self.rng = random.Random(c.get("graine", 12345))
        self.verrou = threading.Lock()
        self.cpt = {}                 # (sens, lcid) -> nombre de trames vues
        self.mcc_mnc = (c["mcc"], c["mnc"])

    def serveur(self, srv):
        while True:
            try:
                ue, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.servir, args=(ue,), daemon=True).start()

    def servir(self, ue):
        ue.settimeout(30)
        try:
            gnb = socket.create_connection(("127.0.0.1", self.port["uu_gnb"]), timeout=10)
        except OSError:
            ue.close()
            return
        t = threading.Thread(target=self.pomper, args=(gnb, ue, DL), daemon=True)
        t.start()
        self.pomper(ue, gnb, UL)
        t.join(timeout=6)
        for s in (ue, gnb):
            try:
                s.close()
            except OSError:
                pass

    def pomper(self, src, dst, sens):
        try:
            while True:
                lcid, contenu = recevoir_trame(src)
                with self.verrou:
                    k = (sens, lcid)
                    self.cpt[k] = self.cpt.get(k, 0) + 1
                    rang = self.cpt[k]
                self.espionner(sens, lcid, contenu, rang)
                sorties, actions = self.appliquer(sens, lcid, contenu, rang)
                self.j.ecrire("wire", liaison="Uu", sens=NOM_SENS[sens], lcid=lcid, rang=rang,
                              h_in=empreinte_trame(lcid, contenu), taille=len(contenu), wire_hex=contenu[:1500].hex(),
                              actions=actions,
                              sorties=[{"h": empreinte_trame(lcid, c), "hex": c[:1500].hex(), "copie": copie}
                                       for (c, copie) in sorties])
                for c, _ in sorties:
                    envoyer_trame(dst, lcid, c)
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    # ------------------------------------------------------------- espion (lecture seule)
    def espionner(self, sens, lcid, contenu, rang):
        if sens == DL and lcid == LCID_SRB1 and rang == 1 and self.conf.get("capture_ecrire"):
            with open(self.conf["capture_ecrire"], "w") as f:
                json.dump({"ancien": contenu.hex()}, f)
        if sens != UL or lcid != LCID_SRB1 or rang != 1:
            return
        try:                                   # avant la securite radio, tout est lisible : PDCP -> RRC -> NAS
            _, ch = rrc.analyser(contenu[2:-4])
            t, c = nas.analyser(ch[rrc.NAS])
            a = identite.analyser_suci(c["identite"])
        except (ValueError, KeyError, IndexError, identite.SuciInvalide):
            return
        if a["schema"] == identite.SCHEMA_NUL:
            msin = identite.bcd_vers_chiffres(a["sortie"])
            texte, lisible = f"SUPI lu en clair : {a['mcc']}{a['mnc']}{msin}", True
        else:
            texte, lisible = ("identité chiffrée (%s) : illisible, %d octets (%s…)" %
                              (identite.NOMS_SCHEMA.get(a["schema"], "?"), len(a["sortie"]), a["sortie"][:6].hex())), False
        self.j.ecrire("espion", liaison="Uu", texte=texte, lisible=lisible, ident_hex=c["identite"].hex())

    # ------------------------------------------------------------- attaques
    def appliquer(self, sens, lcid, contenu, rang):
        sorties, actions = [[contenu, False]], []
        for r in self.regles:
            if r.get("sens") not in (None, NOM_SENS[sens]) or r.get("lcid") not in (None, lcid):
                continue
            r["_n"] += 1
            if r.get("nieme") is not None and r["_n"] != r["nieme"]:
                continue
            a, p = r["action"], r.get("params", {})
            if a == "flip" and sorties:
                b = bytearray(sorties[0][0])
                pos = len(b) // 2 if p.get("milieu") else min(p.get("octet", 6), len(b) - 1)
                b[pos] ^= p.get("masque", 1)
                sorties[0][0] = bytes(b)
                actions.append({"type": "flip", "detail": f"1 bit inversé à l'octet {pos}"})
            elif a == "caps" and sorties:
                b = bytearray(sorties[0][0])
                i = bytes(b).rfind(b"\x2e\x02")           # IE "UE security capability" de la Registration Request
                if i >= 0:
                    b[i + 2] &= ~CAP_EA2 & 0xFF           # l'attaquant retire 128-NEA2
                    sorties[0][0] = bytes(b)
                    actions.append({"type": "modifie", "detail": "capacités de l'UE modifiées : 128-NEA2 retiré (Registration Request non protégée)"})
            elif a == "ber" and sorties and len(sorties[0][0]) >= p.get("min_taille", 0):
                b, n = bytearray(sorties[0][0]), 0
                for i in range(2, len(b)):
                    for bit in range(8):
                        if self.rng.random() < p.get("p", 1e-3):
                            b[i] ^= 1 << bit
                            n += 1
                if n:
                    sorties[0][0] = bytes(b)
                    actions.append({"type": "ber", "detail": f"{n} bit(s) erroné(s) (taux {p.get('p', 1e-3):g})"})
            elif a == "supprime":
                sorties = []
                actions.append({"type": "supprime", "detail": "trame supprimée par l'attaquant"})
            elif a == "rejeu" and sorties:
                sorties.append([sorties[0][0], True])
                actions.append({"type": "rejeu", "detail": "la même trame est renvoyée une 2e fois"})
            elif a == "remplace_ancien" and sorties:
                try:
                    ancien = bytes.fromhex(json.load(open(self.conf["capture_lire"]))["ancien"])
                except (OSError, KeyError, ValueError):
                    continue
                sorties[0][0] = ancien
                actions.append({"type": "rejeu", "detail": "trame d'un ANCIEN attachement renvoyée à la place de la nouvelle"})
        return sorties, actions

    def run(self):
        threading.Thread(target=self.serveur, args=(base.ecouter(self.port["uu_canal"]),), daemon=True).start()
        self.surveiller_arret()
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    Canal().run()
