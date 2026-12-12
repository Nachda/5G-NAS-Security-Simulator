# ============================================================================
# reseau/core.py - Coeur de reseau : AMF (N2, NAS) + fonction UPF minimale (N3)
#
# AMF : termine le NAS (TS 24.501), parle NGAP au gNB (N2, TLS 1.3 mutuel), appelle l'AUSF en SBI
#       (N12, TLS 1.3 mutuel). Verifie HRES* = HXRES*, derive K_AMF puis K_gNB (remis au gNB).
# UPF : recoit sur N3 (GTP-U dans TLS 1.3) les donnees de l'UE DEJA dechiffrees par le gNB,
#       reconstitue les fichiers et renvoie un accuse. (SMF et sessions PDU : hors perimetre.)
# ============================================================================
import hashlib
import os
import secrets
import socket
import ssl
import threading
import time

from crypto import kdf
from protocole import gtpu, nas, ngap
from protocole.cles import ClesNAS  # noqa: F401
from protocole.format import (CAP_EA0, CAP_EA2, CAP_IA2, NEA0, NEA2, NIA2, empreinte_trame, envoyer_trame,
                              recevoir_trame)
from . import tlsutil
from . import base
from .base import Entite
from .journal import Journal

TEID_UL, TEID_DL = 0x101, 0x201
REJET_UNIFORME = nas.construire(nas.REG_REJECT, cause=nas.CAUSE_ILLEGAL_UE)   # meme octets quelle que soit la cause


class Session:
    def __init__(self, amf_id, ran_id):
        self.amf_id, self.ran_id = amf_id, ran_id
        self.etat = "init"
        self.ctx = None            # ContexteNAS
        self.supi = self.rand = self.hxres = self.cid = None
        self.kamf = None
        self.ea = self.ia = 0
        self.resync = 0
        self.abba = b"\x00\x00"
        self.sock = None
        self.verrou = threading.Lock()


class AMF(Entite):
    def __init__(self):
        super().__init__("amf")
        self.prot_ = self.prot()
        c = self.conf
        self.sn = kdf.nom_reseau_service(c["mcc"], c["mnc"])
        self.ctx_ausf = tlsutil.ctx_client(self.certs, "amf")
        self.addr_ausf = ("127.0.0.1", self.port["sbi_ausf"])
        self._ids = 0
        # UPF dans le meme processus, journal separe
        self.ju = Journal(os.path.join(self.dossier, "upf.jsonl"), "upf", c.get("run", ""))
        self.fichiers = {}

    # ------------------------------------------------------------------ N2
    def ecouter(self, srv):
        ctx = tlsutil.ctx_serveur(self.certs, "amf", self.conf.get("core", {}).get("tls12_seulement", False)) if self.prot_.n2_tls else None
        while True:
            try:
                brut, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.servir_n2, args=(brut, ctx), daemon=True).start()

    def servir_n2(self, brut, ctx):
        brut.settimeout(self.conf.get("timeout", 6) + 4)
        sock = brut
        if ctx:
            t0 = time.perf_counter()
            try:
                sock = ctx.wrap_socket(brut, server_side=True)
                self.j.ecrire("tls", liaison="N2", ok=True, **tlsutil.info_tls(sock, (time.perf_counter() - t0) * 1000))
                self.mesure("Poignée de main TLS 1.3 (N2)", (time.perf_counter() - t0) * 1000)
            except (ssl.SSLError, OSError) as e:
                self.j.ecrire("tls", liaison="N2", ok=False, raison=str(getattr(e, "reason", None) or e))
                self.info("ko", "Connexion N2 refusée : " + str(getattr(e, "reason", None) or e))
                brut.close()
                return
        else:
            self.j.ecrire("tls", liaison="N2", ok=True, version=None, suite=None, pair="(aucun)", note="N2 sans protection")
        sess = None
        try:
            while True:
                code, contenu = recevoir_trame(sock)
                pdu_type, ies = ngap.decoder(contenu)
                nom = ngap.nom_message(code, pdu_type)
                pile = ["NGAP", "TLS 1.3"] if ctx else ["NGAP"]
                if code == ngap.NG_SETUP:
                    self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="gnb->amf", pile=pile)
                    rep = ngap.encoder(ngap.SUCCESS, {ngap.IE_AMF_NAME: b"amf.5gc.mnc%s.mcc%s.3gppnetwork.org" % (
                        self.conf["mnc"].encode(), self.conf["mcc"].encode()), ngap.IE_PLMN_SUPPORT: b"\x00\x01"})
                    self.tx("N2", ngap.nom_message(code, ngap.SUCCESS), rep, code, pile, sens="amf->gnb")
                    envoyer_trame(sock, code, rep)
                elif code in (ngap.INITIAL_UE_MESSAGE, ngap.UL_NAS_TRANSPORT):
                    if code == ngap.INITIAL_UE_MESSAGE:
                        self._ids += 1
                        sess = Session(self._ids, ngap.entier(ies[ngap.IE_RAN_UE_ID]))
                        sess.sock = sock
                    if sess is None:
                        continue
                    self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="gnb->amf", pile=pile)
                    self.nas_ul(sess, ies[ngap.IE_NAS_PDU])
                elif code == ngap.INITIAL_CONTEXT_SETUP and pdu_type == ngap.SUCCESS:
                    self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="gnb->amf", pile=pile)
                elif code == ngap.UE_CONTEXT_RELEASE and pdu_type == ngap.SUCCESS:
                    self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="gnb->amf", pile=pile)
                elif code == ngap.ERROR_INDICATION:
                    self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="gnb->amf", pile=pile)
        except (ConnectionError, OSError, ValueError, ssl.SSLError):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def envoyer_ngap(self, sess, code, pdu_type, ies, interne=None):
        contenu = ngap.encoder(pdu_type, ies)
        pile = ["NGAP", "TLS 1.3"] if self.prot_.n2_tls else ["NGAP"]
        self.tx("N2", ngap.nom_message(code, pdu_type), contenu, code, pile, sens="amf->gnb", interne=interne)
        with sess.verrou:
            envoyer_trame(sess.sock, code, contenu)

    def ies_base(self, sess):
        return {ngap.IE_AMF_UE_ID: ngap.octets(sess.amf_id), ngap.IE_RAN_UE_ID: ngap.octets(sess.ran_id)}

    def envoyer_nas(self, sess, pdu, info, nom):
        ies = self.ies_base(sess)
        ies[ngap.IE_NAS_PDU] = pdu
        self.envoyer_ngap(sess, ngap.DL_NAS_TRANSPORT, ngap.INITIATING, ies,
                          interne={"couche": "NAS", "nom": nom, "info": info})

    def rejeter(self, sess, raison):
        """Registration Reject uniforme (cause 3) puis liberation du contexte UE."""
        pdu, info = nas.non_protege(REJET_UNIFORME)
        self.envoyer_nas(sess, pdu, info, "Registration Reject")
        ies = self.ies_base(sess)
        ies[ngap.IE_CAUSE] = bytes([2, 1])
        self.envoyer_ngap(sess, ngap.UE_CONTEXT_RELEASE, ngap.INITIATING, ies)
        sess.etat = "rejete"

    # ------------------------------------------------------------------ NAS
    def nas_ul(self, sess, pdu):
        sht = nas.sht_de(pdu)
        try:
            if sht == nas.SHT_NON:
                msg, info = pdu, {}
                t, ch = nas.analyser(msg)
                if sess.ctx is not None or t not in nas.NON_PROTEGES_UL:
                    self.rx("N2", nas.NOMS.get(t, "NAS"), "rejet", "message NAS non protégé alors que la sécurité est active ou exigée",
                            interne=True)
                    return self.rejeter(sess, "non protégé")
            else:
                if sess.ctx is None:
                    self.rx("N2", "NAS protégé", "rejet", "pas de contexte de sécurité NAS", interne=True)
                    return self.rejeter(sess, "pas de contexte")
                ok, raison, msg, info = nas.verifier(pdu, sess.ctx)
                if not ok:
                    self.rx("N2", "NAS protégé (Security Mode Complete ?)", "rejet", raison, info=info, interne=True)
                    self.info("ko", "AMF : " + raison)
                    return self.rejeter(sess, raison)
                t, ch = nas.analyser(msg)
        except ValueError as e:
            self.rx("N2", "NAS", "rejet", "message NAS mal formé : %s" % e, interne=True)
            return self.rejeter(sess, "mal formé")
        nom = nas.NOMS.get(t, "NAS")
        if t == nas.REG_REQUEST and sess.etat == "init":
            return self.registration(sess, nom, ch, info, msg)
        if t == nas.AUTH_RESPONSE and sess.etat == "auth":
            return self.auth_response(sess, nom, ch)
        if t == nas.AUTH_FAILURE and sess.etat == "auth":
            return self.auth_failure(sess, nom, ch)
        if t == nas.SMC_COMPLETE and sess.etat == "smc":
            return self.smc_complete(sess, nom, info, msg)
        if t == nas.REG_COMPLETE and sess.etat == "accept":
            self.rx("N2", nom, "ok", note="Attachement terminé : le plan de contrôle est protégé de bout en bout",
                    info=info, interne=True)
            sess.etat = "fini"
            return
        self.rx("N2", nom, "rejet", "message inattendu dans l'état " + sess.etat, interne=True)
        self.rejeter(sess, "inattendu")

    def appel_ausf(self, methode, chemin, corps):
        try:
            statut, obj, _, _ = tlsutil.appel_sbi(self.addr_ausf, self.ctx_ausf, methode, chemin, corps,
                                                  timeout=self.conf.get("timeout", 6))
            return statut, obj
        except (OSError, ValueError, ssl.SSLError) as e:
            self.info("ko", "AMF → AUSF : échec de l'appel SBI (%s)" % e)
            return 503, None

    def registration(self, sess, nom, ch, info, msg):
        sess.ea, sess.ia = ch["ea"], ch["ia"]
        sess.ident = ch["identite"]
        self.rx("N2", nom, "ok", note="Registration Request reçue (SUCI + capacités de sécurité de l'UE, non protégées)",
                info=info, interne=True)
        self.demander_vecteur(sess, None)

    def demander_vecteur(self, sess, resync):
        corps = {"supiOrSuci": sess.ident.hex(), "servingNetworkName": self.sn}
        if resync:
            corps["resynchronizationInfo"] = resync
        t0 = time.perf_counter()
        statut, rep = self.appel_ausf("POST", "/nausf-auth/v1/ue-authentications", corps)
        self.mesure("Obtention du vecteur d'authentification (AMF→AUSF→UDM)", (time.perf_counter() - t0) * 1000)
        if statut != 201:
            self.info("ko", "AUSF a refusé la demande (statut %s)" % statut)
            return self.rejeter(sess, "authentification impossible")
        d = rep["5gAuthData"]
        sess.rand, sess.hxres, sess.cid = bytes.fromhex(d["rand"]), bytes.fromhex(d["hxresStar"]), rep["authCtxId"]
        sess.etat = "auth"
        msg = nas.construire(nas.AUTH_REQUEST, rand=sess.rand, autn=bytes.fromhex(d["autn"]), abba=sess.abba)
        pdu, info = nas.non_protege(msg)
        self.etape(5, "Défi d'authentification envoyé")
        self.envoyer_nas(sess, pdu, info, "Authentication Request")

    def auth_response(self, sess, nom, ch):
        res = ch["res_star"]
        hres = kdf.hres_star(sess.rand, res)
        if hres != sess.hxres:
            self.rx("N2", nom, "rejet", "HRES* ≠ HXRES* : l'UE ne connaît pas K (contrôle de l'AMF)", interne=True)
            pdu, info = nas.non_protege(nas.construire(nas.AUTH_REJECT))
            self.envoyer_nas(sess, pdu, info, "Authentication Reject")
            ies = self.ies_base(sess)
            ies[ngap.IE_CAUSE] = bytes([2, 1])
            self.envoyer_ngap(sess, ngap.UE_CONTEXT_RELEASE, ngap.INITIATING, ies)
            sess.etat = "rejete"
            return
        statut, rep = self.appel_ausf("PUT", f"/nausf-auth/v1/ue-authentications/{sess.cid}/5g-aka-confirmation",
                                      {"resStar": res.hex()})
        if statut != 200 or rep.get("authResult") != "AUTHENTICATION_SUCCESS":
            self.rx("N2", nom, "rejet", "RES* refusé par l'AUSF", interne=True)
            return self.rejeter(sess, "RES*")
        self.rx("N2", nom, "ok", note="HRES* = HXRES* puis RES* = XRES* (AUSF) : l'UE est authentifiée", interne=True)
        self.etape(8, "Authentification de l'UE confirmée")
        sess.supi = rep["supi"]
        kseaf = bytes.fromhex(rep["kseaf"])
        sess.kamf = kdf.derive_kamf(kseaf, sess.supi, sess.abba)
        self.cle("K_AMF", sess.kamf, de="K_SEAF")
        # choix des algorithmes (TS 33.501 6.7.1.1) : NIA2 obligatoire, NEA2 sinon NEA0 si autorise
        if not sess.ia & CAP_IA2:
            return self.refuser_caps(sess, "aucun algorithme d'intégrité commun (NIA0 interdit)")
        if sess.ea & CAP_EA2:
            nea = NEA2
        elif sess.ea & CAP_EA0 and self.conf.get("algos_nuls", True):
            nea = NEA0
        else:
            return self.refuser_caps(sess, "aucun algorithme de chiffrement commun")
        sess.ctx = nas.ContexteNAS("amf", sess.kamf, NIA2, nea, self.prot_)
        self.cle("K_NASint", sess.ctx.k_int, de="K_AMF")
        self.cle("K_NASenc", sess.ctx.k_enc, de="K_AMF")
        # le message REPETE les capacites recues : c'est la defense contre la retrogradation (T6)
        msg = nas.construire(nas.SMC, nea=nea, nia=NIA2, ea=sess.ea, ia=sess.ia)
        pdu, info = nas.proteger(msg, nas.SHT_I_NEUF, sess.ctx)
        sess.etat = "smc"
        self.etape(9, "Mode sécurisé NAS commandé")
        self.envoyer_nas(sess, pdu, info, "Security Mode Command")

    def refuser_caps(self, sess, raison):
        self.info("ko", "AMF : " + raison)
        self.rejeter(sess, raison)

    def auth_failure(self, sess, nom, ch):
        cause = ch["cause"]
        if cause == nas.CAUSE_SYNCH_FAILURE and ch.get("auts") and sess.resync < 1:
            sess.resync += 1
            self.rx("N2", nom, "rejet", "l'UE refuse le défi : cause 21 (échec de synchronisation, SQN) → resynchronisation",
                    interne=True)
            return self.demander_vecteur(sess, {"rand": sess.rand.hex(), "auts": ch["auts"].hex()})
        txt = {20: "cause 20 (MAC failure) : l'UE ne reconnaît pas le réseau", 21: "cause 21 (SQN)"}.get(cause, "cause %d" % cause)
        self.rx("N2", nom, "rejet", "l'UE refuse l'authentification : " + txt, interne=True)
        ies = self.ies_base(sess)
        ies[ngap.IE_CAUSE] = bytes([2, 1])
        self.envoyer_ngap(sess, ngap.UE_CONTEXT_RELEASE, ngap.INITIATING, ies)
        sess.etat = "rejete"

    def smc_complete(self, sess, nom, info, msg):
        self.rx("N2", nom, "ok", note="MAC-I valide et message chiffré : les deux côtés ont les mêmes clés NAS", info=info,
                interne=True)
        kgnb = kdf.derive_kgnb(sess.kamf, 0)
        self.cle("K_gNB", kgnb, de="K_AMF + NAS COUNT UL", note="remise au gNB par NGAP (SecurityKey)")
        guti = b"\x00\x01\x02" + secrets.token_bytes(4)
        accept, info_a = nas.proteger(nas.construire(nas.REG_ACCEPT, guti=guti), nas.SHT_IC, sess.ctx)
        ies = self.ies_base(sess)
        ies[ngap.IE_SECURITY_KEY] = kgnb
        ies[ngap.IE_UE_SEC_CAP] = bytes([sess.ea, sess.ia])
        ies[ngap.IE_NAS_PDU] = accept
        sess.etat = "accept"
        self.etape(10, "K_gNB remise au gNB")
        self.envoyer_ngap(sess, ngap.INITIAL_CONTEXT_SETUP, ngap.INITIATING, ies,
                          interne={"couche": "NAS", "nom": "Registration Accept", "info": info_a})

    # ------------------------------------------------------------------ UPF (N3)
    def ecouter_upf(self, srv):
        ctx = tlsutil.ctx_serveur(self.certs, "amf") if self.prot_.n2_tls else None
        while True:
            try:
                brut, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.servir_n3, args=(brut, ctx), daemon=True).start()

    def servir_n3(self, brut, ctx):
        brut.settimeout(self.conf.get("timeout", 6) + 4)
        sock = brut
        if ctx:
            t0 = time.perf_counter()
            try:
                sock = ctx.wrap_socket(brut, server_side=True)
                self.ju.ecrire("tls", liaison="N3", ok=True, **tlsutil.info_tls(sock, (time.perf_counter() - t0) * 1000))
            except (ssl.SSLError, OSError) as e:
                self.ju.ecrire("tls", liaison="N3", ok=False, raison=str(e))
                brut.close()
                return
        pile = ["GTP-U", "TLS 1.3"] if ctx else ["GTP-U"]
        fich = {}
        try:
            while True:
                code, contenu = recevoir_trame(sock)
                teid, charge = gtpu.decapsuler(contenu)
                nom = "G-PDU (TEID 0x%x)" % teid
                if teid != TEID_UL:
                    self.ju.ecrire("rx", liaison="N3", nom=nom, verdict="rejet", raison="TEID inconnu", pile=pile)
                    continue
                h = empreinte_trame(code, contenu)
                self.ju.ecrire("rx", liaison="N3", nom=nom, verdict="ok", h=h, pile=pile, sens="gnb->upf", pdu_hex=contenu[:200].hex(),
                               taille=len(contenu), clair_len=len(charge))
                if charge[:1] == b"F":
                    nl = charge[1]
                    nomf = os.path.basename(charge[2:2 + nl].decode("utf-8", "replace")) or "fichier.bin"
                    i = int.from_bytes(charge[2 + nl:4 + nl], "big")
                    total = int.from_bytes(charge[4 + nl:6 + nl], "big")
                    f = fich.setdefault(nomf, {"total": total, "m": {}})
                    f["m"][i] = charge[6 + nl:]
                elif charge[:1] == b"E":
                    self.finir_fichiers(sock, fich, pile)
                    fich = {}
        except (ConnectionError, OSError, ValueError, ssl.SSLError):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def finir_fichiers(self, sock, fich, pile):
        resume = []
        for nomf, f in fich.items():
            manquants = [i for i in range(f["total"]) if i not in f["m"]]
            data = b"".join(f["m"].get(i, b"") for i in range(f["total"]))
            dossier = self.conf.get("sortie")
            if dossier:
                os.makedirs(dossier, exist_ok=True)
                with open(os.path.join(dossier, nomf), "wb") as fh:
                    fh.write(data)
            sha = hashlib.sha256(data).hexdigest()
            self.ju.ecrire("fichier", role="reception", nom=nomf, taille=len(data), sha256=sha, chunks=f["total"],
                           complet=not manquants, manquants=manquants,
                           texte=data.decode("utf-8") if nomf.endswith(".txt") and not manquants and len(data) < 4000 else None)
            resume.append(f"{nomf}: {len(data)} o, sha256={sha[:8]}" + (f", {len(manquants)} morceau(x) manquant(s)" if manquants else ""))
        ack = b"A" + ("Reçu — " + " ; ".join(resume)).encode("utf-8")
        pkt = gtpu.encapsuler(TEID_DL, ack)
        h = empreinte_trame(0xFF, pkt)
        self.ju.ecrire("tx", liaison="N3", nom="G-PDU (accusé de réception)", pile=pile, sens="upf->gnb", h=h, taille=len(pkt),
                       pdu_hex=pkt[:200].hex(), clair_hex=ack[:48].hex(), clair_len=len(ack))
        envoyer_trame(sock, 0xFF, pkt)

    def run(self):
        s2, s3 = base.ecouter(self.port["n2_amf"]), base.ecouter(self.port["n3_upf"])
        threading.Thread(target=self.ecouter, args=(s2,), daemon=True).start()
        threading.Thread(target=self.ecouter_upf, args=(s3,), daemon=True).start()
        self.surveiller_arret(lambda: (self.ju.ecrire("proc", duree_s=0), self.ju.fermer()))
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    AMF().run()
