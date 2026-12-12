# ============================================================================
# reseau/base.py - Socle commun des programmes (UE, canal, gNB, AMF, AUSF, UDM...)
# Chaque programme est lance par l'orchestrateur : python -m reseau.<nom> <conf.json>
# ============================================================================
import json
import os
import sys
import threading
import time

from crypto.kdf import empreinte
from protocole.format import empreinte_trame
from .journal import Journal, apercu

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Entite:
    def __init__(self, nom, chemin_conf=None):
        self.nom = nom
        chemin_conf = chemin_conf or sys.argv[1]
        with open(chemin_conf, encoding="utf-8") as f:
            self.conf = json.load(f)
        self.dossier = self.conf["dossier"]
        self.certs = os.path.join(RACINE, self.conf.get("certs", "certs"))
        self.j = Journal(os.path.join(self.dossier, nom + ".jsonl"), nom, self.conf.get("run", ""))
        self.port = self.conf["ports"]
        self.t_debut = time.perf_counter()
        self._arret = threading.Event()

    # --- cycle de vie -------------------------------------------------------------
    def pret(self):
        open(os.path.join(self.dossier, f"pret_{self.nom}"), "w").close()

    def surveiller_arret(self, au_arret=None):
        """Les serveurs s'arretent proprement quand l'orchestrateur cree le fichier `stop`."""
        def veille():
            while not os.path.exists(os.path.join(self.dossier, "stop")):
                time.sleep(0.05)
            self.terminer(au_arret)
        threading.Thread(target=veille, daemon=True).start()

    def terminer(self, au_arret=None, code=0):
        try:
            if au_arret:
                au_arret()
            self.mesure_processus()
        finally:
            self.j.fermer()
            os._exit(code)

    def mesure_processus(self):
        try:
            import psutil
            p = psutil.Process()
            t = p.cpu_times()
            self.j.ecrire("proc", cpu_s=round(t.user + t.system, 3), rss_mo=round(p.memory_info().rss / 2 ** 20, 1),
                          duree_s=round(time.perf_counter() - self.t_debut, 3))
        except Exception:
            self.j.ecrire("proc", duree_s=round(time.perf_counter() - self.t_debut, 3))

    # --- evenements usuels --------------------------------------------------------
    def etape(self, n, nom):
        self.j.ecrire("etape", n=n, nom=nom)

    def cle(self, nom, valeur, de="", note=""):
        self.j.ecrire("cle", nom=nom, fp=empreinte(valeur), de=de, note=note)

    def info(self, niveau, texte):
        self.j.ecrire("info", niveau=niveau, texte=texte)

    def mesure(self, nom, valeur, unite="ms"):
        self.j.ecrire("mesure", nom=nom, valeur=round(valeur, 3), unite=unite)

    def tx(self, liaison, nom, contenu, code=0, pile=(), sens=None, info=None, interne=None, clair=b"", **kw):
        """Evenement d'emission. `h` relie emission, canal et reception (empreinte de la trame)."""
        h = empreinte_trame(code, contenu)
        self.j.ecrire("tx", liaison=liaison, nom=nom, sens=sens, pile=list(pile), taille=len(contenu), h=h,
                      pdu_hex=bytes(contenu)[:1500].hex(), info=info, interne=interne, **(apercu(clair) if clair else {}), **kw)
        return h

    def rx(self, liaison, nom, verdict, raison="", note="", contenu=None, code=0, info=None, clair=b"",
           interne=False, sens=None, pile=(), **kw):
        info = info or {}
        h = empreinte_trame(code, contenu) if contenu is not None and not interne else None
        self.j.ecrire("rx", liaison=liaison, nom=nom, verdict=verdict, raison=raison, note=note, sens=sens,
                      pile=list(pile), h=h, interne=interne, mac_recu=info.get("mac_recu", ""),
                      mac_calc=info.get("mac_calc", ""), count=info.get("count"),
                      dernier_count=info.get("dernier_count"), dur_mac_ms=info.get("dur_mac_ms"),
                      dur_enc_ms=info.get("dur_enc_ms"), info=info or None, **(apercu(clair) if clair else {}), **kw)

    def prot(self):
        from protocole.verif import Protections
        return Protections.depuis_dict(self.conf.get("prot"))


def chemin_donnees(conf, *parts):
    return os.path.join(RACINE, *parts)


def ecouter(port, attente=8):
    """Socket d'ecoute deja liee : appelee AVANT d'annoncer `pret`."""
    import socket
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(attente)
    return srv
