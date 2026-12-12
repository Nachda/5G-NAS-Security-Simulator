# ============================================================================
# reseau/gnb.py - gNodeB
#   Uu (vers l'UE)  : RRC + PDCP (128-NIA2 / 128-NEA2, cles K_RRCint, K_RRCenc, K_UPenc)
#   N2 (vers l'AMF) : NGAP dans TLS 1.3 mutuel ; le NAS est transporte SANS etre lu (opaque)
#   N3 (vers l'UPF) : GTP-U dans TLS 1.3 mutuel ; il y envoie les donnees utilisateur dechiffrees
# Le gNB ne connait jamais K_AMF ni les cles NAS : il recoit seulement K_gNB de l'AMF.
# ============================================================================
import socket
import ssl
import threading
import time

from protocole import gtpu, ngap, nas, rrc
from protocole.cles import ClesAS
from protocole.format import (BEARER_DRB1, BEARER_SRB1, CAP_EA0, CAP_EA2, CAP_IA2, LCID_DRB1, LCID_SRB0, LCID_SRB1,
                              NEA0, NEA2, NIA2, empreinte_trame, envoyer_trame, recevoir_trame)
from protocole.pdcp import PDCP
from . import tlsutil
from . import base
from .base import Entite
from .core import TEID_DL, TEID_UL  # noqa: F401

RAN_UE_ID = 1


class GNB(Entite):
    def __init__(self):
        super().__init__("gnb")
        c = self.conf
        self.prot_ = self.prot()
        self.opt = c.get("gnb", {})
        self.mac_len = c.get("maci", 4)
        self.up_int = c.get("up_integrite", False)
        self.n2 = self.n3 = None
        self.verrou_n2 = threading.Lock()
        self.ue = None
        self.srb = self.drb = None
        self.amf_id = 0
        self.nas_accept = None
        self.alg = (0, 0)
        self.tamper_fait = False
        self.pile_n2 = ["NGAP", "TLS 1.3"] if self.prot_.n2_tls else ["NGAP"]

    # ------------------------------------------------------------- N2 / N3
    def _ctx(self):
        if self.opt.get("tls12_seulement"):                     # S11 : un pair qui ne sait pas faire TLS 1.3
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.minimum_version = c.maximum_version = ssl.TLSVersion.TLSv1_2
            c.load_cert_chain(f"{self.certs}/gnb.pem", f"{self.certs}/gnb.key")
            c.load_verify_locations(f"{self.certs}/ca.pem")
            c.check_hostname = False
            return c
        return tlsutil.ctx_client(self.certs, "gnb")

    def _connecter(self, port, liaison):
        adresse = ("127.0.0.1", port)
        if not self.prot_.n2_tls:
            s = socket.create_connection(adresse, timeout=10)
            self.j.ecrire("tls", liaison=liaison, ok=True, version=None, suite=None, pair="(aucun)",
                          note="%s sans protection (TLS désactivé)" % liaison)
            return s
        try:
            s, info = tlsutil.connecter_tls(adresse, self._ctx())
        except (ssl.SSLError, OSError) as e:
            raison = str(getattr(e, "reason", None) or e)
            self.j.ecrire("tls", liaison=liaison, ok=False, raison=raison)
            self.info("ko", f"{liaison} : connexion TLS refusée ({raison})")
            return None
        self.j.ecrire("tls", liaison=liaison, ok=True, **info)
        self.mesure(f"Poignée de main TLS 1.3 ({liaison})", info["duree_ms"])
        return s

    def n2_envoyer(self, code, pdu_type, ies, interne=None):
        contenu = ngap.encoder(pdu_type, ies)
        self.tx("N2", ngap.nom_message(code, pdu_type), contenu, code, self.pile_n2, sens="gnb->amf", interne=interne)
        with self.verrou_n2:
            envoyer_trame(self.n2, code, contenu)

    def demarrer_n2(self):
        self.n2 = self._connecter(self.port["n2_tap"], "N2")
        if self.n2 is None:
            return
        self.n2.settimeout(None)
        ies = {ngap.IE_GLOBAL_RAN_ID: b"\x00\x01\x00\x00\x01", ngap.IE_RAN_NODE_NAME: b"gNB-ENSATE-1",
               ngap.IE_SUPPORTED_TA: b"\x00\x00\x01" + b"\x00\x01"}
        self.n2_envoyer(ngap.NG_SETUP, ngap.INITIATING, ies)
        threading.Thread(target=self.boucle_n2, daemon=True).start()

    def boucle_n2(self):
        try:
            while True:
                code, contenu = recevoir_trame(self.n2)
                pdu_type, ies = ngap.decoder(contenu)
                nom = ngap.nom_message(code, pdu_type)
                if ngap.IE_AMF_UE_ID in ies:
                    self.amf_id = ngap.entier(ies[ngap.IE_AMF_UE_ID])
                self.rx("N2", nom, "ok", contenu=contenu, code=code, sens="amf->gnb", pile=self.pile_n2)
                if code == ngap.DL_NAS_TRANSPORT:
                    self.rrc_envoyer(rrc.DL_INFO_TRANSFER, nas=ies[ngap.IE_NAS_PDU], interne=self._interne_nas(ies[ngap.IE_NAS_PDU]))
                elif code == ngap.INITIAL_CONTEXT_SETUP:
                    self.contexte_initial(ies)
                elif code == ngap.UE_CONTEXT_RELEASE:
                    self.liberer(ies)
        except (ConnectionError, OSError, ValueError, ssl.SSLError):
            pass

    @staticmethod
    def _interne_nas(pdu):
        """Description du NAS transporte (le gNB ne la lit pas ; sert a l'affichage seulement)."""
        sht = nas.sht_de(pdu)
        if sht == 0:
            try:
                t, _ = nas.analyser(pdu)
                return {"couche": "NAS", "nom": nas.NOMS.get(t, "NAS"), "info": nas.non_protege(pdu)[1]}
            except ValueError:
                return None
        return {"couche": "NAS", "nom": "NAS protégé (opaque pour le gNB)", "info": {"sht": sht, "integrite": True,
                "chiffrement": sht in (2, 4), "champs": [["EPD", 1], ["SHT", 1], ["MAC", 4], ["SQN", 1], ["Message NAS", len(pdu) - 7]]}}

    # ------------------------------------------------------------- Uu
    def serveur_uu(self, srv):
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self.servir_ue, args=(conn,), daemon=True).start()

    def uu_envoyer(self, lcid, contenu, nom, pile, info=None, interne=None, clair=b""):
        self.tx("Uu", nom, contenu, lcid, pile, sens="DL", info=info, interne=interne, clair=clair)
        try:
            envoyer_trame(self.ue, lcid, contenu)
        except OSError:
            pass

    def rrc_envoyer(self, type_, interne=None, clair=b"", **kw):
        if self.ue is None or self.srb is None:
            return
        msg = rrc.construire(type_, **kw)
        pdu, info = self.srb.emettre(msg)
        self.uu_envoyer(LCID_SRB1, pdu, rrc.NOMS[type_], ["RRC", "PDCP"], info, interne, clair)

    def servir_ue(self, conn):
        conn.settimeout(self.conf.get("timeout", 6) + 4)
        self.ue = conn
        self.srb = PDCP("SRB1", BEARER_SRB1, "gnb", False, self.prot_, self.mac_len)
        self.drb = PDCP("DRB1", BEARER_DRB1, "gnb", True, self.prot_, self.mac_len)
        try:
            while True:
                lcid, pdu = recevoir_trame(conn)
                if lcid == LCID_SRB0:
                    self.srb0(pdu)
                elif lcid == LCID_SRB1:
                    self.srb1(pdu)
                elif lcid == LCID_DRB1:
                    self.drb1(pdu)
        except (ConnectionError, OSError, ValueError, socket.timeout):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def srb0(self, pdu):
        try:
            t, ch = rrc.analyser(pdu)
        except ValueError:
            return self.rx("Uu", "RRC (SRB0)", "rejet", "message RRC mal formé", contenu=pdu, code=LCID_SRB0, sens="UL")
        self.rx("Uu", rrc.NOMS.get(t, "RRC"), "ok", contenu=pdu, code=LCID_SRB0, sens="UL", pile=["RRC"],
                note="demande de connexion radio (aucune sécurité à ce stade)")
        if t == rrc.SETUP_REQUEST:
            rep = rrc.construire(rrc.SETUP, transaction=0, srb1=b"pdcp-config")
            self.uu_envoyer(LCID_SRB0, rep, "RRCSetup", ["RRC"], {"integrite": False, "chiffrement": False,
                            "champs": [["Type", 1], ["Configuration SRB1", 14]]})

    def srb1(self, pdu):
        ok, raison, data, info = self.srb.recevoir(pdu)
        nom = "RRC"
        t = ch = None
        if ok:
            try:
                t, ch = rrc.analyser(data)
                nom = rrc.NOMS[t]
            except ValueError:
                ok, raison = False, "message RRC mal formé"
        self.rx("Uu", nom, "ok" if ok else "rejet", raison, contenu=pdu, code=LCID_SRB1, sens="UL", pile=["RRC", "PDCP"],
                info=info)
        if not ok:
            return
        if t in (rrc.SETUP_COMPLETE, rrc.UL_INFO_TRANSFER):
            nas_pdu = ch.get(rrc.NAS, b"")
            self.rx("Uu", "NAS (opaque pour le gNB)", "relai", note="transmis à l'AMF sans être lu", interne=True,
                    pile=["NAS"])
            if self.opt.get("tamper_nas") and not self.tamper_fait and nas.sht_de(nas_pdu) not in (0, None):
                self.tamper_fait = True
                b = bytearray(nas_pdu)
                b[8] ^= 0x01
                nas_pdu = bytes(b)
                self.info("attaque", "gNB malveillant : 1 bit du NAS relayé est modifié avant l'envoi à l'AMF")
            if self.n2 is None:
                self.info("ko", "N2 indisponible : le gNB ne peut pas joindre le cœur de réseau")
                return self.liberer({})
            ies = {ngap.IE_RAN_UE_ID: ngap.octets(RAN_UE_ID), ngap.IE_NAS_PDU: nas_pdu}
            if t == rrc.SETUP_COMPLETE:
                ies[ngap.IE_USER_LOC] = b"\x00\x01\x00\x00\x01\x00\x00\x01"
                ies[ngap.IE_RRC_CAUSE] = bytes([rrc.CAUSE_MO_SIGNALLING])
                self.n2_envoyer(ngap.INITIAL_UE_MESSAGE, ngap.INITIATING, ies, interne=self._interne_nas(nas_pdu))
            else:
                ies[ngap.IE_AMF_UE_ID] = ngap.octets(self.amf_id)
                self.n2_envoyer(ngap.UL_NAS_TRANSPORT, ngap.INITIATING, ies, interne=self._interne_nas(nas_pdu))
        elif t == rrc.SECURITY_MODE_COMPLETE:
            self.etape(12, "Reconfiguration RRC (porteuse de données)")
            self.rrc_envoyer(rrc.RECONFIGURATION, transaction=1, meas_cfg=b"event A3, offset 3 dB", drb=1,
                             nas=self.nas_accept or b"",
                             interne=self._interne_nas(self.nas_accept) if self.nas_accept else None)
            ies = {ngap.IE_AMF_UE_ID: ngap.octets(self.amf_id), ngap.IE_RAN_UE_ID: ngap.octets(RAN_UE_ID)}
            self.n2_envoyer(ngap.INITIAL_CONTEXT_SETUP, ngap.SUCCESS, ies)

    # ------------------------------------------------------------- contexte de securite radio
    def contexte_initial(self, ies):
        self.amf_id = ngap.entier(ies[ngap.IE_AMF_UE_ID])
        kgnb = ies[ngap.IE_SECURITY_KEY]
        ea, ia = ies[ngap.IE_UE_SEC_CAP][0], ies[ngap.IE_UE_SEC_CAP][1]
        self.nas_accept = ies.get(ngap.IE_NAS_PDU)
        if not ia & CAP_IA2:
            self.info("ko", "gNB : aucun algorithme d'intégrité commun")
            return self.liberer({})
        if ea & CAP_EA2:
            nea = NEA2
        elif ea & CAP_EA0 and self.conf.get("algos_nuls", True):
            nea = NEA0
        else:
            self.info("ko", "gNB : aucun algorithme de chiffrement commun")
            return self.liberer({})
        ks = ClesAS(kgnb, NIA2, nea)
        self.cle("K_gNB", kgnb, de="reçue de l'AMF (N2)")
        for nom, k in (("K_RRCint", ks.k_rrc_int), ("K_RRCenc", ks.k_rrc_enc), ("K_UPenc", ks.k_up_enc)):
            self.cle(nom, k, de="K_gNB")
        self.srb.configurer(ks.k_rrc_int, ks.k_rrc_enc, NIA2, nea)
        self.drb.configurer(ks.k_up_int, ks.k_up_enc, NIA2, nea)
        # le Security Mode Command est protege en integrite (nouvelles cles) mais pas chiffre
        self.srb.activer(int_tx=True, int_rx=True, enc_rx=True)
        self.etape(11, "Mode sécurisé radio commandé")
        self.rrc_envoyer(rrc.SECURITY_MODE_COMMAND, cipher=nea, integrity=NIA2, transaction=0,
                         clair=b"NEA=%d NIA=%d" % (nea, NIA2))
        self.srb.activer(enc_tx=True)
        self.drb.activer(int_tx=self.up_int, int_rx=self.up_int, enc_tx=True, enc_rx=True)

    def liberer(self, ies):
        if self.srb is not None and self.ue is not None:
            self.rrc_envoyer(rrc.RELEASE)
        if self.n2 is not None and ies:
            r = {ngap.IE_AMF_UE_ID: ngap.octets(self.amf_id), ngap.IE_RAN_UE_ID: ngap.octets(RAN_UE_ID)}
            self.n2_envoyer(ngap.UE_CONTEXT_RELEASE, ngap.SUCCESS, r)
        time.sleep(0.05)
        try:
            self.ue.shutdown(socket.SHUT_WR)
        except (OSError, AttributeError):
            pass

    # ------------------------------------------------------------- plan usager
    def drb1(self, pdu):
        ok, raison, data, info = self.drb.recevoir(pdu)
        self.rx("Uu", "Données utilisateur (DRB1)", "ok" if ok else "rejet", raison, contenu=pdu, code=LCID_DRB1,
                sens="UL", pile=["PDCP"], info=info, clair=data if ok else b"")
        if not ok:
            return
        if self.n3 is None:
            self.n3 = self._connecter(self.port["n3_tap"], "N3")
            if self.n3 is None:
                return
        paquet = gtpu.encapsuler(TEID_UL, data)
        pile = ["GTP-U", "TLS 1.3"] if self.prot_.n2_tls else ["GTP-U"]
        self.tx("N3", "G-PDU (données utilisateur)", paquet, 0xFF, pile, sens="gnb->upf", clair=data)
        envoyer_trame(self.n3, 0xFF, paquet)
        if data[:1] == b"E":
            try:
                code, rep = recevoir_trame(self.n3)
                _, charge = gtpu.decapsuler(rep)
            except (ConnectionError, OSError, ValueError, socket.timeout):
                return
            self.rx("N3", "G-PDU (accusé de réception)", "ok", contenu=rep, code=code, sens="upf->gnb", pile=pile)
            out, info = self.drb.emettre(charge)
            self.uu_envoyer(LCID_DRB1, out, "Accusé de réception (données)", ["PDCP"], info, clair=charge)

    def run(self):
        threading.Thread(target=self.serveur_uu, args=(base.ecouter(self.port["uu_gnb"]),), daemon=True).start()
        self.demarrer_n2()
        time.sleep(0.15)
        self.surveiller_arret()
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    GNB().run()
