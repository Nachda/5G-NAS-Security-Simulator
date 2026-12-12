# ============================================================================
# reseau/ausf.py - AUSF (TS 33.501 6.1.3.2, TS 29.509)
#   POST /nausf-auth/v1/ue-authentications                         demande d'authentification
#   PUT  /nausf-auth/v1/ue-authentications/{id}/5g-aka-confirmation confirmation (RES*)
# L'AUSF garde XRES*, calcule HXRES* (pour l'AMF) et derive K_SEAF apres confirmation.
# ============================================================================
import hmac
import secrets
import threading

from crypto import kdf
from . import tlsutil
from .base import Entite


class AUSF(Entite):
    def __init__(self):
        super().__init__("ausf")
        self.contextes = {}
        self.verrou = threading.Lock()
        self.ctx_udm = tlsutil.ctx_client(self.certs, "ausf")
        self.addr_udm = ("127.0.0.1", self.port["sbi_udm"])

    def _log(self, sens, liaison, de, vers, **kw):
        self.j.ecrire("sbi", sens=sens, liaison=liaison, de=de, vers=vers, **kw)

    def traiter(self, methode, chemin, corps, pair):
        el = chemin.strip("/").split("/")
        if methode == "POST" and el == ["nausf-auth", "v1", "ue-authentications"]:
            return self.demande(corps, chemin, pair)
        if methode == "PUT" and len(el) == 5 and el[4] == "5g-aka-confirmation":
            return self.confirmation(el[3], corps, chemin, pair)
        return 404, {"cause": "RESOURCE_NOT_FOUND"}

    def demande(self, corps, chemin, pair):
        sn, ident = corps["servingNetworkName"], corps["supiOrSuci"]
        masque = dict(corps, supiOrSuci=ident[:16] + "…")
        if corps.get("resynchronizationInfo"):
            masque["resynchronizationInfo"] = "RAND + AUTS"
        self._log("req", "N12", "AMF", "AUSF", methode="POST", chemin=chemin, corps=masque, tls=pair)
        req = {"servingNetworkName": sn, "ausfInstanceId": "ausf-1"}
        if corps.get("resynchronizationInfo"):
            req["resynchronizationInfo"] = corps["resynchronizationInfo"]
        statut, rep, info, _ = tlsutil.appel_sbi(
            self.addr_udm, self.ctx_udm, "POST",
            f"/nudm-ueau/v1/{ident}/security-information/generate-auth-data", req)
        if statut != 200:
            self._log("rep", "N12", "AUSF", "AMF", statut=statut, corps=rep)
            return statut, rep
        self._log("rep", "N13", "UDM", "AUSF", statut=200, corps="vecteur HE AV reçu", tls=info)
        av = rep["authenticationVector"]
        rand, xres = bytes.fromhex(av["rand"]), bytes.fromhex(av["xresStar"])
        cid = secrets.token_hex(8)
        with self.verrou:
            self.contextes[cid] = {"xres": xres, "kausf": bytes.fromhex(av["kausf"]), "supi": rep["supi"], "sn": sn}
        hxres = kdf.hres_star(rand, xres)
        self.cle("K_AUSF", bytes.fromhex(av["kausf"]), de="CK||IK")
        sortie = {"authType": "5G_AKA", "authCtxId": cid,
                  "5gAuthData": {"rand": av["rand"], "hxresStar": hxres.hex(), "autn": av["autn"]},
                  "_links": {"5g-aka": {"href": f"/nausf-auth/v1/ue-authentications/{cid}/5g-aka-confirmation"}}}
        self._log("rep", "N12", "AUSF", "AMF", statut=201, corps=sortie)
        return 201, sortie

    def confirmation(self, cid, corps, chemin, pair):
        self._log("req", "N12", "AMF", "AUSF", methode="PUT", chemin=chemin, corps={"resStar": "(RES* de l'UE)"}, tls=pair)
        with self.verrou:
            c = self.contextes.pop(cid, None)
        if c is None:
            return 404, {"cause": "CONTEXT_NOT_FOUND"}
        res = bytes.fromhex(corps["resStar"])
        if not hmac.compare_digest(res, c["xres"]):
            self.info("ko", "RES* ≠ XRES* : l'UE ne connaît pas K")
            rep = {"authResult": "AUTHENTICATION_FAILURE"}
            self._log("rep", "N12", "AUSF", "AMF", statut=200, corps=rep)
            return 200, rep
        kseaf = kdf.derive_kseaf(c["kausf"], c["sn"])
        self.info("ok", "RES* = XRES* : authentification de l'UE confirmée")
        self.cle("K_SEAF", kseaf, de="K_AUSF")
        self._log("rep", "N12", "AUSF", "AMF", statut=200,
                  corps={"authResult": "AUTHENTICATION_SUCCESS", "supi": c["supi"], "kseaf": "(secret, empreinte %s)" % kdf.empreinte(kseaf)})
        return 200, {"authResult": "AUTHENTICATION_SUCCESS", "supi": c["supi"], "kseaf": kseaf.hex()}

    def run(self):
        srv = tlsutil.serveur_sbi(("127.0.0.1", self.port["sbi_ausf"]), tlsutil.ctx_serveur(self.certs, "ausf"), self.traiter)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.surveiller_arret(srv.shutdown)
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    AUSF().run()
