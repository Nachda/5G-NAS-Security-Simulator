# ============================================================================
# reseau/tap.py - Espion sur les liens gNB <-> coeur (N2 et N3)
# Relaie les octets sans les modifier et regarde ce qui passe. Il ne connait AUCUNE cle.
#   - avec TLS 1.3 : il ne voit que des enregistrements TLS (octets illisibles)
#   - sans TLS     : il lit les trames NGAP / GTP-U ; il lit meme K_gNB (IE SecurityKey) et
#                    le texte des fichiers de l'utilisateur (sur N3 les donnees sont dechiffrees)
# ============================================================================
import socket
import threading

from crypto.kdf import empreinte
from protocole import gtpu, ngap
from . import base
from .base import Entite


class Tap(Entite):
    def __init__(self):
        super().__init__("tap")
        self.tls = self.conf["prot"].get("n2_tls", True)

    def ecouter(self, srv, port_cible, liaison):
        while True:
            try:
                a, _ = srv.accept()
            except OSError:
                return
            try:
                b = socket.create_connection(("127.0.0.1", port_cible), timeout=10)
            except OSError:
                a.close()
                continue
            for src, dst, sens in ((a, b, "gnb->coeur"), (b, a, "coeur->gnb")):
                threading.Thread(target=self.pomper, args=(src, dst, sens, liaison), daemon=True).start()

    def pomper(self, src, dst, sens, liaison):
        tampon = b""
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if self.tls:
                    tls = data[:1] in (b"\x16", b"\x17", b"\x14", b"\x15") and data[1:2] == b"\x03"
                    self.j.ecrire("wire", liaison=liaison, sens=sens, octets=len(data), wire_hex=data[:48].hex(),
                                  tls=tls, lisible=False)
                    if tls and not hasattr(self, "_vu_" + liaison):
                        setattr(self, "_vu_" + liaison, True)
                        self.j.ecrire("espion", liaison=liaison, lisible=False,
                                      texte=f"{liaison} : enregistrements TLS 1.3 chiffrés, rien de lisible ({len(data)} o vus)",
                                      ident_hex=data[:12].hex())
                else:
                    tampon = self.analyser(tampon + data, sens, liaison)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def analyser(self, tampon, sens, liaison):
        """Sans TLS : decoupe les trames [longueur(2) | type | contenu] et les lit."""
        while len(tampon) >= 3:
            n = int.from_bytes(tampon[:2], "big")
            if len(tampon) < 2 + n:
                break
            code, contenu = tampon[2], tampon[3:2 + n]
            tampon = tampon[2 + n:]
            if liaison == "N2":
                self.lire_ngap(code, contenu, sens)
            else:
                self.lire_gtpu(contenu, sens)
        return tampon

    def lire_ngap(self, code, contenu, sens):
        try:
            pdu_type, ies = ngap.decoder(contenu)
        except ValueError:
            return
        nom = ngap.nom_message(code, pdu_type)
        txt = f"N2 lisible : {nom}"
        if ngap.IE_SECURITY_KEY in ies:
            txt += f" — K_gNB lue en clair (empreinte {empreinte(ies[ngap.IE_SECURITY_KEY])}) : l'espion peut dériver toutes les clés radio"
        if ngap.IE_NAS_PDU in ies:
            txt += f" — NAS-PDU de {len(ies[ngap.IE_NAS_PDU])} o visible"
        self.j.ecrire("wire", liaison="N2", sens=sens, octets=len(contenu), wire_hex=contenu[:48].hex(), tls=False, lisible=True)
        self.j.ecrire("espion", liaison="N2", lisible=True, texte=txt, ident_hex=contenu[:12].hex(), k_gnb_emp=(
            empreinte(ies[ngap.IE_SECURITY_KEY]) if ngap.IE_SECURITY_KEY in ies else None))

    def lire_gtpu(self, contenu, sens):
        try:
            _, charge = gtpu.decapsuler(contenu)
        except ValueError:
            return
        txt = None
        if charge[:1] == b"F":
            nl = charge[1]
            donnees = charge[6 + nl:]
            try:
                t = donnees.decode("utf-8")
                if t.isprintable() or "\n" in t:
                    txt = f"N3 lisible : le texte de l'utilisateur apparaît en clair : « {t.strip()[:70]} »"
            except UnicodeDecodeError:
                txt = f"N3 lisible : {len(donnees)} octets de fichier (image) en clair"
        self.j.ecrire("wire", liaison="N3", sens=sens, octets=len(contenu), wire_hex=contenu[:48].hex(), tls=False, lisible=True)
        if txt:
            self.j.ecrire("espion", liaison="N3", lisible=True, texte=txt, ident_hex=charge[:12].hex())

    def run(self):
        s2, s3 = base.ecouter(self.port["n2_tap"]), base.ecouter(self.port["n3_tap"])
        threading.Thread(target=self.ecouter, args=(s2, self.port["n2_amf"], "N2"), daemon=True).start()
        threading.Thread(target=self.ecouter, args=(s3, self.port["n3_upf"], "N3"), daemon=True).start()
        self.surveiller_arret()
        self.pret()
        threading.Event().wait()


if __name__ == "__main__":
    Tap().run()
