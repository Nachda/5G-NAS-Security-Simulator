# ============================================================================
# reseau/udm.py - UDM + ARPF + SIDF (TS 23.501) : base d'abonnes, desanonymisation du SUCI,
# generation des vecteurs d'authentification 5G HE AV. Serveur SBI (HTTP/1.1 + JSON sur TLS 1.3 mutuel).
#   POST /nudm-ueau/v1/{suciOuSupi}/security-information/generate-auth-data
# ============================================================================
import json
import os
import threading
import time

from crypto import kdf
from protocole import identite
from protocole.aka import Aka
from . import tlsutil
from .base import Entite
from .journal import Journal  # noqa: F401

ERREUR = {"cause": "USER_NOT_FOUND"}       # reponse unique : SUCI invalide ou abonne inconnu (menace T10)


class UDM(Entite):
    def __init__(self):
        super().__init__("udm")
        self.verrou = threading.Lock()
        self.chemin_bdd = os.path.join(self.conf["racine"], self.conf["config"], "udm.json")
        with open(self.chemin_bdd, encoding="utf-8") as f:
            self.bdd = json.load(f)
        self.cles_reseau = {}
        for sch, c in self.bdd["cles_reseau"].items():
            if sch == "12":
                self.cles_reseau[12] = (int(c["d"]), int(c["n"]))
            else:
                self.cles_reseau[int(sch)] = bytes.fromhex(c["priv"])
        self.aka_mode = self.conf.get("aka", "milenage")

    def sauver(self):
        # les SQN sont ecrits dans config/udm.json : ils survivent entre scenarios
        with open(self.chemin_bdd, "w", encoding="utf-8") as f:
            json.dump(self.bdd, f, indent=2)

    def generer(self, methode, chemin, corps, pair):
        t0 = time.perf_counter()
        elements = chemin.strip("/").split("/")
        self.j.ecrire("sbi", sens="req", liaison="N13", de="AUSF", vers="UDM", methode=methode, chemin=chemin,
                      corps={k: v for k, v in (corps or {}).items() if k != "resynchronizationInfo"}
                      | ({"resynchronizationInfo": "RAND + AUTS"} if corps and corps.get("resynchronizationInfo") else {}),
                      tls=pair)
        if len(elements) != 5 or elements[4] != "generate-auth-data" or not corps:
            return self._rep(400, {"cause": "MANDATORY_IE_MISSING"})
        ident = bytes.fromhex(elements[2]) if all(c in "0123456789abcdef" for c in elements[2]) else b""
        sn = corps["servingNetworkName"]
        # --- SIDF : le SUCI devient SUPI -------------------------------------------
        try:
            t1 = time.perf_counter()
            supi = identite.deconcealer(ident, self.cles_reseau)
            sch = identite.analyser_suci(ident)["schema"]
            self.mesure("Désanonymisation du SUCI (SIDF)", (time.perf_counter() - t1) * 1000)
            self.etape(3, "SUCI déchiffré")
            self.j.ecrire("info", niveau="ok", texte="SIDF : schéma %s → SUPI retrouvé" % identite.NOMS_SCHEMA.get(sch, sch)
                          if sch else "SIDF : SUPI reçu EN CLAIR (schéma nul, aucune protection)")
        except identite.SuciInvalide:
            self.info("ko", "SIDF : SUCI illisible")
            return self._rep(404, ERREUR)
        with self.verrou:
            ab = self.bdd["abonnes"].get(supi)
            if ab is None:
                self.info("ko", "UDM : abonné inconnu")
                return self._rep(404, ERREUR)
            aka = Aka(bytes.fromhex(ab["k"]), bytes.fromhex(ab["opc"]), self.aka_mode)
            rs = corps.get("resynchronizationInfo")
            if rs:
                sqn_ms = aka.resynchroniser(bytes.fromhex(rs["rand"]), bytes.fromhex(rs["auts"]))
                if sqn_ms is None:
                    self.info("ko", "Resynchronisation refusée : MAC-S invalide (AUTS non authentique, ou RAND différent)")
                    return self._rep(403, {"cause": "AUTHENTICATION_REJECTED"})
                ab["sqn"] = int.from_bytes(sqn_ms, "big")
                self.info("ok", "Resynchronisation : SQN_MS retrouvé via AUTS (f1*, f5*) = %d" % ab["sqn"])
            ab["sqn"] += 32      # pas entre deux vecteurs (TS 33.102 annexe C)
            sqn = ab["sqn"].to_bytes(6, "big")
            self.sauver()
        v = aka.vecteur_he(sqn, sn)
        self.etape(4, "Vecteur d'authentification généré")
        self.cle("K (UDM)", bytes.fromhex(ab["k"]), note="clé de l'abonné : ne quitte jamais l'UDM")
        self.cle("K_AUSF", v["kausf"], de="CK||IK")
        self.mesure("Génération du vecteur d'authentification", (time.perf_counter() - t0) * 1000)
        rep = {"authType": "5G_AKA", "supi": supi,
               "authenticationVector": {"avType": "5G_HE_AKA", "rand": v["rand"].hex(), "autn": v["autn"].hex(),
                                        "xresStar": v["xres_star"].hex(), "kausf": v["kausf"].hex()}}
        return self._rep(200, rep)

    def _rep(self, statut, obj):
        masque = json.loads(json.dumps(obj))
        av = masque.get("authenticationVector")
        if av:
            av["xresStar"], av["kausf"] = "(secret, empreinte " + kdf.empreinte(bytes.fromhex(av["xresStar"])) + ")", \
                "(secret, empreinte " + kdf.empreinte(bytes.fromhex(av["kausf"])) + ")"
        self.j.ecrire("sbi", sens="rep", liaison="N13", de="UDM", vers="AUSF", statut=statut, corps=masque)
        return statut, obj

    def run(self):
        ctx = tlsutil.ctx_serveur(self.certs, "udm")
        srv = tlsutil.serveur_sbi(("127.0.0.1", self.port["sbi_udm"]), ctx, self.generer)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.surveiller_arret(srv.shutdown)
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    UDM().run()
