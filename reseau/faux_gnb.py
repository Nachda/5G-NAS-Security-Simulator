# ============================================================================
# reseau/faux_gnb.py - Faux reseau (scenario S8) : joue le gNB et l'AMF SANS connaitre K
# Il voit l'identite de l'UE et tente de l'authentifier avec un defi fabrique, puis avec un
# Security Mode Command dont il ne peut pas calculer le MAC-I (il n'a aucune cle).
# ============================================================================
import secrets
import socket
import threading

from protocole import nas, rrc
from protocole.format import LCID_SRB0, LCID_SRB1, envoyer_trame, recevoir_trame
from protocole.pdcp import PDCP
from .base import Entite


class FauxGNB(Entite):
    def __init__(self):
        super().__init__("faux_gnb")
        self.pdcp = PDCP("SRB1", 0, "gnb")

    def envoyer(self, lcid, contenu, nom, pile):
        self.tx("Uu", nom, contenu, lcid, pile, sens="DL", info={"integrite": False, "chiffrement": False},
                origine="attaquant")
        envoyer_trame(self.conn, lcid, contenu)

    def servir(self, conn):
        self.conn = conn
        conn.settimeout(8)
        try:
            while True:
                lcid, pdu = recevoir_trame(conn)
                if lcid == LCID_SRB0:
                    self.rx("Uu", "RRCSetupRequest", "ok", contenu=pdu, code=lcid, sens="UL", note="reçu par le faux gNB")
                    self.envoyer(LCID_SRB0, rrc.construire(rrc.SETUP, transaction=0, srb1=b"pdcp-config"), "RRCSetup", ["RRC"])
                    continue
                ok, _, data, info = self.pdcp.recevoir(pdu)
                self.rx("Uu", "trame SRB1", "ok", contenu=pdu, code=lcid, sens="UL", note="reçu par le faux gNB (le vrai gNB ne voit rien)")
                try:
                    t, ch = rrc.analyser(data)
                    t_nas, c = nas.analyser(ch[rrc.NAS])
                except (ValueError, KeyError):
                    break
                if t_nas == nas.REG_REQUEST:
                    faux = nas.construire(nas.AUTH_REQUEST, rand=secrets.token_bytes(16), autn=secrets.token_bytes(16))
                    self.envoi_nas(faux, "Authentication Request (forgée)")
                elif t_nas == nas.AUTH_RESPONSE:
                    # il n'a aucune cle : MAC-I au hasard
                    faux = nas.construire(nas.SMC, nea=2, nia=2, ea=0x20, ia=0x20)
                    pdu_nas = bytes([0x7E, 3]) + secrets.token_bytes(4) + b"\x00" + faux
                    self.envoi_nas(pdu_nas, "NAS Security Mode Command (forgé, MAC-I au hasard)")
                else:
                    break
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            conn.close()

    def envoi_nas(self, nas_pdu, nom):
        msg = rrc.construire(rrc.DL_INFO_TRANSFER, nas=nas_pdu)
        pdu, info = self.pdcp.emettre(msg)
        self.tx("Uu", nom, pdu, LCID_SRB1, ["RRC", "PDCP"], sens="DL", info=info, origine="attaquant",
                interne={"couche": "NAS", "nom": nom, "info": {"integrite": False, "chiffrement": False}})
        envoyer_trame(self.conn, LCID_SRB1, pdu)

    def run(self):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.port["uu_gnb"]))
        srv.listen(2)
        self.surveiller_arret()
        self.pret()
        while True:
            c, _ = srv.accept()
            threading.Thread(target=self.servir, args=(c,), daemon=True).start()


if __name__ == "__main__":
    FauxGNB().run()
