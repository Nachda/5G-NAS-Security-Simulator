# ============================================================================
# reseau/ue.py - Equipement utilisateur : USIM simulee (K, OPc, SQN), NAS, RRC, PDCP
# Procedure : RRC Setup -> Registration Request (SUCI) -> 5G-AKA -> Security Mode NAS ->
# Security Mode radio -> Reconfiguration (Registration Accept) -> donnees chiffrees.
# ============================================================================
import hashlib
import json
import os
import secrets
import socket
import time

from crypto import kdf
from protocole import identite, nas, rrc
from protocole.aka import Aka
from protocole.cles import ClesAS
from protocole.format import (BEARER_DRB1, BEARER_SRB1, CAP_EA0, CAP_EA2, CAP_IA2, LCID_DRB1, LCID_SRB0, LCID_SRB1,
                              envoyer_trame, recevoir_trame)
from protocole.pdcp import PDCP
from . import base
from .base import Entite


class UE(Entite):
    def __init__(self):
        super().__init__("ue")
        c = self.conf
        self.prot_ = self.prot()
        self.opt = c.get("ue", {})
        self.chemin_usim = os.path.join(c["racine"], c["config"], "usim.json")
        with open(self.chemin_usim, encoding="utf-8") as f:
            self.usim = json.load(f)
        self.supi = self.opt.get("supi_force") or self.usim["supi"]
        k = bytes.fromhex(self.opt["k_force"]) if self.opt.get("k_force") else bytes.fromhex(self.usim["k"])
        self.aka = Aka(k, bytes.fromhex(self.usim["opc"]), c.get("aka", "milenage"))
        self.sn = kdf.nom_reseau_service(self.usim["mcc"], self.usim["mnc"])
        self.sqn_ue = int(self.opt.get("sqn_force", self.usim["sqn_ue"]))
        self.ea, self.ia = CAP_EA0 | CAP_EA2, CAP_IA2          # capacites declarees (NEA0, NEA2 ; NIA2)
        self.mac_len = c.get("maci", 4)
        self.up_int = c.get("up_integrite", False)
        self.srb = PDCP("SRB1", BEARER_SRB1, "ue", False, self.prot_, self.mac_len)
        self.drb = PDCP("DRB1", BEARER_DRB1, "ue", True, self.prot_, self.mac_len)
        self.ctx = None
        self.kamf = self.kgnb = None
        self.sock = None
        self.fini = False
        self.bilan = {"attache": False, "raison": "", "ack": None}

    # ------------------------------------------------------------------ utilitaires
    def echec(self, raison, fin=True):
        if not self.bilan["raison"]:
            self.bilan["raison"] = raison
        self.info("ko", "L'UE abandonne : " + raison)
        if fin:
            self.fini = True

    def uu_tx(self, lcid, contenu, nom, pile, info=None, interne=None, clair=b""):
        self.tx("Uu", nom, contenu, lcid, pile, sens="UL", info=info, interne=interne, clair=clair)
        envoyer_trame(self.sock, lcid, contenu)

    def rrc_tx(self, type_, interne=None, clair=b"", **kw):
        pdu, info = self.srb.emettre(rrc.construire(type_, **kw))
        self.uu_tx(LCID_SRB1, pdu, rrc.NOMS[type_], ["RRC", "PDCP"], info, interne, clair)

    def nas_protege(self, type_, nom, sht=nas.SHT_IC, **kw):
        pdu, info = nas.proteger(nas.construire(type_, **kw), sht, self.ctx)
        return pdu, {"couche": "NAS", "nom": nom, "info": info}

    # ------------------------------------------------------------------ boucle principale
    def run(self):
        try:
            self.sock = socket.create_connection(("127.0.0.1", self.port["uu_canal"]), timeout=self.conf.get("timeout", 6))
            self.etape(1, "Connexion radio demandée")
            rq = rrc.construire(rrc.SETUP_REQUEST, ue_identity=secrets.token_bytes(5), cause=rrc.CAUSE_MO_SIGNALLING)
            self.uu_tx(LCID_SRB0, rq, "RRCSetupRequest", ["RRC"], {"integrite": False, "chiffrement": False,
                       "champs": [["Type", 1], ["ue-Identity", 5], ["Cause", 1]]})
            while not self.fini:
                try:
                    lcid, pdu = recevoir_trame(self.sock)
                except socket.timeout:
                    self.echec("aucune réponse du réseau (délai dépassé)")
                    break
                except (ConnectionError, OSError):
                    self.echec("connexion fermée par le réseau")
                    break
                if lcid == LCID_SRB0:
                    self.srb0(pdu)
                elif lcid == LCID_SRB1:
                    self.srb1(pdu)
                elif lcid == LCID_DRB1:
                    self.drb1(pdu)
        except OSError as e:
            self.echec("radio indisponible : %s" % e)
        finally:
            time.sleep(0.25)
            try:
                self.sock.close()
            except (OSError, AttributeError):
                pass
            with open(os.path.join(self.dossier, "ue_bilan.json"), "w", encoding="utf-8") as f:
                json.dump(self.bilan, f)
            self.terminer()

    # ------------------------------------------------------------------ SRB0 : RRCSetup
    def srb0(self, pdu):
        try:
            t, _ = rrc.analyser(pdu)
        except ValueError:
            return self.rx("Uu", "RRC (SRB0)", "rejet", "message RRC mal formé", contenu=pdu, code=LCID_SRB0, sens="DL")
        self.rx("Uu", rrc.NOMS.get(t, "RRC"), "ok", contenu=pdu, code=LCID_SRB0, sens="DL", pile=["RRC"])
        if t != rrc.SETUP:
            return
        schema = identite.SCHEMA_PAR_NOM[self.conf.get("schema", "rsa")] if self.prot_.suci else identite.SCHEMA_NUL
        pub = None
        if schema == identite.SCHEMA_RSA:
            c = self.usim["cles_publiques"]["12"]
            pub = (int(c["e"]), int(c["n"]))
        elif schema:
            pub = bytes.fromhex(self.usim["cles_publiques"][str(schema)]["pub"])
        t0 = time.perf_counter()
        suci = identite.construire_suci(self.supi, self.usim["mcc"], self.usim["mnc"], schema, pub)
        self.mesure("Calcul du SUCI (%s)" % identite.NOMS_SCHEMA[schema], (time.perf_counter() - t0) * 1000)
        msg, info_n = nas.non_protege(nas.construire(nas.REG_REQUEST, identite=suci, ea=self.ea, ia=self.ia))
        self.etape(2, "Demande d'enregistrement (SUCI + capacités)")
        self.rrc_tx(rrc.SETUP_COMPLETE, plmn=1, nas=msg, interne={"couche": "NAS", "nom": "Registration Request", "info": info_n},
                    clair=(b"SUPI " + self.supi.encode()) if schema == 0 else b"SUCI")

    # ------------------------------------------------------------------ SRB1
    def srb1(self, pdu):
        if self.srb.k_int is None:
            try:
                t0, ch0 = rrc.analyser(pdu[2:len(pdu) - self.mac_len])
            except ValueError:
                t0 = None
            if t0 == rrc.SECURITY_MODE_COMMAND:
                return self.as_smc(pdu, ch0)
        ok, raison, data, info = self.srb.recevoir(pdu)
        nom, t, ch = "RRC", None, {}
        if ok:
            try:
                t, ch = rrc.analyser(data)
                nom = rrc.NOMS[t]
            except ValueError:
                ok, raison = False, "message RRC mal formé"
        self.rx("Uu", nom, "ok" if ok else "rejet", raison, contenu=pdu, code=LCID_SRB1, sens="DL", pile=["RRC", "PDCP"], info=info)
        if not ok:
            return
        if t == rrc.DL_INFO_TRANSFER:
            self.nas_dl(ch.get(rrc.NAS, b""))
        elif t == rrc.RECONFIGURATION:
            self.reconfiguration(ch)
        elif t == rrc.RELEASE:
            self.echec("connexion libérée par le réseau (RRCRelease)")

    def nas_dl(self, pdu):
        sht = nas.sht_de(pdu)
        info = {}
        try:
            if sht == nas.SHT_NON:
                t, ch = nas.analyser(pdu)
                if t not in nas.NON_PROTEGES_DL or (self.ctx is not None and t not in (nas.REG_REJECT, nas.AUTH_REJECT)):
                    return self.rx("Uu", nas.NOMS.get(t, "NAS"), "rejet", "message NAS non protégé refusé", interne=True)
                msg = pdu
            else:
                if sht == nas.SHT_I_NEUF and self.ctx is None:
                    if self.kamf is None:
                        return self.rx("Uu", "Security Mode Command", "rejet", "pas de K_AMF : authentification non faite", interne=True)
                    nia, nea = nas.lire_algos_smc(pdu)
                    ctx_neuf = nas.ContexteNAS("ue", self.kamf, nia, nea, self.prot_)
                    ok, raison, msg, info = nas.verifier(pdu, ctx_neuf)
                    if not ok:
                        self.rx("Uu", "Security Mode Command", "rejet", raison, info=info, interne=True)
                        return self.echec(raison)
                    self.ctx = ctx_neuf
                elif self.ctx is None:
                    return self.rx("Uu", "NAS protégé", "rejet", "pas de contexte de sécurité NAS", interne=True)
                else:
                    ok, raison, msg, info = nas.verifier(pdu, self.ctx)
                    if not ok:
                        self.rx("Uu", "NAS protégé", "rejet", raison, info=info, interne=True)
                        return self.echec(raison)
                t, ch = nas.analyser(msg)
        except ValueError as e:
            return self.rx("Uu", "NAS", "rejet", "NAS invalide : %s" % e, interne=True)
        nom = nas.NOMS.get(t, "NAS")
        if t == nas.AUTH_REQUEST:
            self.auth_request(ch)
        elif t == nas.SMC:
            self.smc(ch, info)
        elif t in (nas.REG_REJECT, nas.AUTH_REJECT):
            self.rx("Uu", nom, "rejet", "le réseau refuse l'enregistrement", interne=True)
            self.echec(nom + " reçu")
        else:
            self.rx("Uu", nom, "rejet", "message NAS inattendu", interne=True)

    # --- 5G-AKA --------------------------------------------------------------------
    def auth_request(self, ch):
        nom = "Authentication Request"
        rand, autn = ch["rand"], ch["autn"]
        self.etape(6, "L'UE vérifie le défi (AUTN)")
        if self.opt.get("usurpateur"):
            res = {"ok": True, "res_star": secrets.token_bytes(16), "kausf": secrets.token_bytes(32),
                   "sqn": autn[:6]}
        else:
            res = self.aka.verifier_autn(rand, autn, self.sqn_ue.to_bytes(6, "big"), self.sn,
                                         self.prot_.aka_check, self.prot_.sqn_check)
        if not res["ok"]:
            if res["cause"] == nas.CAUSE_MAC_FAILURE:
                texte = "MAC-A invalide : le réseau ne connaît pas K (faux réseau ?)"
            else:
                texte = f"SQN {int.from_bytes(res['sqn'], 'big')} ≤ {self.sqn_ue} : ancien défi rejoué (échec de synchronisation)"
            self.rx("Uu", nom, "rejet", texte, interne=True)
            msg, info = nas.non_protege(nas.construire(nas.AUTH_FAILURE, cause=res["cause"], auts=res["auts"]))
            self.rrc_tx(rrc.UL_INFO_TRANSFER, nas=msg, interne={"couche": "NAS", "nom": "Authentication Failure (cause %d)" % res["cause"], "info": info})
            self.bilan["raison"] = self.bilan["raison"] or texte
            return
        self.sqn_ue = max(self.sqn_ue, int.from_bytes(res["sqn"], "big"))
        if self.conf.get("ue", {}).get("persister", True) and not self.opt.get("usurpateur"):
            self.usim["sqn_ue"] = self.sqn_ue
            with open(self.chemin_usim, "w", encoding="utf-8") as f:
                json.dump(self.usim, f, indent=2)
        self.rx("Uu", nom, "ok", note="MAC-A valide et SQN frais : le réseau est authentique", interne=True)
        kseaf = kdf.derive_kseaf(res["kausf"], self.sn)
        self.kamf = kdf.derive_kamf(kseaf, self.supi, ch["abba"])
        self.cle("K (USIM)", self.aka.k, note="ne voyage jamais")
        self.cle("K_AUSF", res["kausf"], de="CK||IK")
        self.cle("K_SEAF", kseaf, de="K_AUSF")
        self.cle("K_AMF", self.kamf, de="K_SEAF + SUPI")
        self.kgnb = kdf.derive_kgnb(self.kamf, 0)
        self.cle("K_gNB", self.kgnb, de="K_AMF + NAS COUNT UL")
        msg, info = nas.non_protege(nas.construire(nas.AUTH_RESPONSE, res_star=res["res_star"]))
        self.etape(7, "Réponse de l'UE (RES*)")
        self.rrc_tx(rrc.UL_INFO_TRANSFER, nas=msg, interne={"couche": "NAS", "nom": "Authentication Response", "info": info},
                    clair=b"RES* (16 octets)")

    def smc(self, ch, info):
        nom = "Security Mode Command"
        if self.prot_.caps_check and (ch["ea"], ch["ia"]) != (self.ea, self.ia):
            raison = (f"capacités rappelées (EA {ch['ea']:#04x}, IA {ch['ia']:#04x}) ≠ capacités envoyées "
                      f"({self.ea:#04x}, {self.ia:#04x}) : RÉTROGRADATION DÉTECTÉE")
            self.rx("Uu", nom, "rejet", raison, info=info, interne=True)
            self.ctx = None
            return self.echec("rétrogradation d'algorithme détectée")
        if ch["nia"] != 2 or not (self.ea & (CAP_EA2 if ch["nea"] == 2 else CAP_EA0)):
            self.rx("Uu", nom, "rejet", "algorithmes choisis hors des capacités de l'UE", info=info, interne=True)
            return self.echec("algorithme NAS refusé")
        self.rx("Uu", nom, "ok", note=f"MAC-I valide, capacités rappelées identiques → NEA{ch['nea']}/NIA{ch['nia']} confirmés",
                info=info, interne=True)
        self.etape(9, "L'UE vérifie le mode sécurisé NAS")
        self.cle("K_NASint", self.ctx.k_int, de="K_AMF")
        self.cle("K_NASenc", self.ctx.k_enc, de="K_AMF")
        pdu, interne = self.nas_protege(nas.SMC_COMPLETE, "Security Mode Complete", nas.SHT_IC_NEUF)
        self.rrc_tx(rrc.UL_INFO_TRANSFER, nas=pdu, interne=interne)

    # --- securite radio --------------------------------------------------------------
    def as_smc(self, pdu, ch):
        nom = "SecurityModeCommand"
        nea, nia = ch[rrc.CIPHER][0], ch[rrc.INTEGRITY][0]
        permis = self.kgnb is not None and nia == 2 and self.ia & CAP_IA2 and \
            self.ea & (CAP_EA2 if nea == 2 else CAP_EA0 if nea == 0 else 0)
        if not permis:
            self.rx("Uu", nom, "rejet", "algorithmes radio hors des capacités de l'UE ou pas de K_gNB", contenu=pdu,
                    code=LCID_SRB1, sens="DL")
            return self.echec("Security Mode radio refusé")
        ks = ClesAS(self.kgnb, nia, nea)
        # verification differee : les algorithmes viennent du message lui-meme
        self.srb.configurer(ks.k_rrc_int, ks.k_rrc_enc, nia, nea)
        self.srb.activer(int_rx=True)
        ok, raison, data, info = self.srb.recevoir(pdu)
        self.rx("Uu", nom, "ok" if ok else "rejet", raison, contenu=pdu, code=LCID_SRB1, sens="DL", pile=["RRC", "PDCP"], info=info,
                note="Sécurité radio activée (NIA/NEA confirmés par un MAC-I valide)" if ok else "")
        if not ok:
            self.srb.k_int = None
            self.srb.activer(int_rx=False)
            return self.echec(raison)
        self.srb.activer(int_tx=True, enc_tx=True, enc_rx=True)
        self.drb.configurer(ks.k_up_int, ks.k_up_enc, nia, nea)
        self.drb.activer(int_tx=self.up_int, int_rx=self.up_int, enc_tx=True, enc_rx=True)
        for n, k in (("K_RRCint", ks.k_rrc_int), ("K_RRCenc", ks.k_rrc_enc), ("K_UPenc", ks.k_up_enc)):
            self.cle(n, k, de="K_gNB")
        self.rrc_tx(rrc.SECURITY_MODE_COMPLETE, transaction=0)

    def reconfiguration(self, ch):
        pdu_nas = ch.get(rrc.NAS, b"")
        ok, raison, msg, info = nas.verifier(pdu_nas, self.ctx) if self.ctx and pdu_nas else (False, "pas de NAS", b"", {})
        t = None
        if ok:
            try:
                t, _ = nas.analyser(msg)
            except ValueError:
                ok, raison = False, "NAS invalide"
        if not ok or t != nas.REG_ACCEPT:
            self.rx("Uu", "Registration Accept", "rejet", raison or "message inattendu", info=info, interne=True)
            return self.echec(raison or "Registration Accept invalide")
        self.rx("Uu", "Registration Accept", "ok", info=info, interne=True,
                note="NAS déchiffré et authentifié de bout en bout (le gNB n'a rien pu lire)")
        self.bilan["attache"] = True
        self.rrc_tx(rrc.RECONFIGURATION_COMPLETE, transaction=1)
        pdu, interne = self.nas_protege(nas.REG_COMPLETE, "Registration Complete")
        self.etape(13, "Enregistrement accepté")
        self.rrc_tx(rrc.UL_INFO_TRANSFER, nas=pdu, interne=interne)
        self.rrc_tx(rrc.MEASUREMENT_REPORT, meas=b"RSRP=-87 dBm; RSRQ=-11 dB; cell=1", clair=b"RSRP=-87 dBm; RSRQ=-11 dB; cell=1")
        noms = self.conf.get("donnees", [])
        if noms:
            self.envoyer_donnees(noms)
        else:
            self.fini = True

    # --- donnees utilisateur -----------------------------------------------------------
    def envoyer_donnees(self, noms):
        self.etape(14, "Données utilisateur chiffrées (K_UPenc)")
        taille = self.conf.get("taille_morceau", 512)
        for nom in noms:
            with open(os.path.join(base.RACINE, "donnees", os.path.basename(nom)), "rb") as f:
                octets = f.read()
            nb = nom.encode("utf-8")
            total = max(1, -(-len(octets) // taille))
            self.j.ecrire("fichier", role="envoi", nom=nom, taille=len(octets), sha256=hashlib.sha256(octets).hexdigest(),
                          chunks=total, texte=octets.decode("utf-8") if nom.endswith(".txt") and len(octets) < 4000 else None)
            for i in range(total):
                corps = b"F" + bytes([len(nb)]) + nb + i.to_bytes(2, "big") + total.to_bytes(2, "big") + octets[i * taille:(i + 1) * taille]
                pdu, info = self.drb.emettre(corps)
                self.uu_tx(LCID_DRB1, pdu, f"Données : {nom} [{i + 1}/{total}]", ["PDCP"], info, clair=corps[6 + len(nb):])
        pdu, info = self.drb.emettre(b"E")
        self.uu_tx(LCID_DRB1, pdu, "Fin de transfert", ["PDCP"], info, clair=b"E")

    def drb1(self, pdu):
        ok, raison, data, info = self.drb.recevoir(pdu)
        self.rx("Uu", "Accusé de réception (données)", "ok" if ok else "rejet", raison, contenu=pdu, code=LCID_DRB1,
                sens="DL", pile=["PDCP"], info=info, clair=data if ok else b"")
        if ok and data[:1] == b"A":
            self.bilan["ack"] = data[1:].decode("utf-8", "replace")
        self.fini = True


if __name__ == "__main__":
    UE().run()
